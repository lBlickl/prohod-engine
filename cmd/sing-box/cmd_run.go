package main

import (
	"context"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	runtimeDebug "runtime/debug"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/sagernet/sing-box"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/experimental/deprecated"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badjson"
	"github.com/sagernet/sing/service"

	"github.com/spf13/cobra"
)

var commandRun = &cobra.Command{
	Use:   "run",
	Short: "Run service",
	Run: func(cmd *cobra.Command, args []string) {
		err := run()
		if err != nil {
			log.Fatal(err)
		}
	},
}

func init() {
	mainCommand.AddCommand(commandRun)
}

type OptionsEntry struct {
	content []byte
	path    string
	options option.Options
}

func readConfigAt(ctx context.Context, path string) (*OptionsEntry, error) {
	var (
		configContent []byte
		err           error
	)
	if path == "stdin" {
		configContent, err = io.ReadAll(os.Stdin)
	} else {
		configContent, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, E.Cause(err, "read config at ", path)
	}
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, configContent)
	if err != nil {
		return nil, E.Cause(err, "decode config at ", path)
	}
	return &OptionsEntry{
		content: configContent,
		path:    path,
		options: options,
	}, nil
}

func readConfig(ctx context.Context) ([]*OptionsEntry, error) {
	var optionsList []*OptionsEntry
	for _, path := range configPaths {
		optionsEntry, err := readConfigAt(ctx, path)
		if err != nil {
			return nil, err
		}
		optionsList = append(optionsList, optionsEntry)
	}
	for _, directory := range configDirectories {
		entries, err := os.ReadDir(directory)
		if err != nil {
			return nil, E.Cause(err, "read config directory at ", directory)
		}
		for _, entry := range entries {
			if !strings.HasSuffix(entry.Name(), ".json") || entry.IsDir() {
				continue
			}
			optionsEntry, err := readConfigAt(ctx, filepath.Join(directory, entry.Name()))
			if err != nil {
				return nil, err
			}
			optionsList = append(optionsList, optionsEntry)
		}
	}
	sort.Slice(optionsList, func(i, j int) bool {
		return optionsList[i].path < optionsList[j].path
	})
	return optionsList, nil
}

func readConfigAndMerge(ctx context.Context) (option.Options, error) {
	optionsList, err := readConfig(ctx)
	if err != nil {
		return option.Options{}, err
	}
	return mergeOptionsList(ctx, optionsList)
}

func mergeOptionsList(ctx context.Context, optionsList []*OptionsEntry) (option.Options, error) {
	if len(optionsList) == 1 {
		return optionsList[0].options, nil
	}
	var (
		mergedMessage json.RawMessage
		err           error
	)
	for _, options := range optionsList {
		mergedMessage, err = badjson.MergeJSON(ctx, options.options.RawMessage, mergedMessage, false)
		if err != nil {
			return option.Options{}, E.Cause(err, "merge config at ", options.path)
		}
	}
	var mergedOptions option.Options
	err = mergedOptions.UnmarshalJSONContext(ctx, mergedMessage)
	if err != nil {
		return option.Options{}, E.Cause(err, "unmarshal merged config")
	}
	return mergedOptions, nil
}

func create(ctx context.Context, options option.Options) (*box.Box, context.CancelFunc, error) {
	if disableColor {
		if options.Log == nil {
			options.Log = &option.LogOptions{}
		}
		options.Log.DisableColor = true
	}
	ctx, cancel := context.WithCancel(ctx)
	instance, err := box.New(box.Options{
		Context:                    ctx,
		Options:                    options,
		NetworkNamespaceHolderArgs: []string{"/proc/self/exe", commandNetnsHolder.Use},
	})
	if err != nil {
		cancel()
		return nil, nil, E.Cause(err, "create service")
	}

	osSignals := make(chan os.Signal, 1)
	signal.Notify(osSignals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	startCtx, finishStart := context.WithCancel(context.Background())
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		_, loaded := <-osSignals
		if loaded {
			cancel()
			go closeMonitor(startCtx)
		}
	}()
	err = instance.Start()
	signal.Stop(osSignals)
	close(osSignals)
	<-watched
	if err == nil && ctx.Err() != nil {
		// a signal came too late for the start to see it: an instance whose context is
		// cancelled would listen and fail every connection
		instance.Close()
		err = ctx.Err()
	}
	finishStart()
	if err != nil {
		cancel()
		return nil, nil, E.Cause(err, "start service")
	}
	return instance, cancel, nil
}

func run() error {
	ctx := deprecated.ContextWithCollector(service.ExtendContext(globalCtx))
	optionsList, err := readConfig(ctx)
	if err != nil {
		return err
	}
	options, err := mergeOptionsList(ctx, optionsList)
	if err != nil {
		return err
	}
	err = runInUserNamespaceIfNeeded(options, optionsList)
	if err != nil {
		return err
	}
	// apart from each other, so that a stop is not lost behind a reload that waits
	stopSignals, reloadSignals := make(chan os.Signal, 1), make(chan os.Signal, 1)
	signal.Notify(stopSignals, os.Interrupt, syscall.SIGTERM)
	signal.Notify(reloadSignals, syscall.SIGHUP)
	defer signal.Stop(stopSignals)
	defer signal.Stop(reloadSignals)
	// running is the configuration of the instance a reload has closed: what check does not
	// see (a rule that names a rule set that does not exist, a port in use) is found by the
	// start of the new one, and then the old one is started again instead of ending the
	// program. Empty before the first start. goingBack: the start that comes is that of the
	// old one, there is no other way back.
	var (
		running   json.RawMessage
		goingBack bool
	)
	for {
		content := options.RawMessage
		instance, cancel, createErr := create(ctx, options)
		if createErr != nil {
			switch {
			case pending(stopSignals):
				return createErr
			case pending(reloadSignals):
				// create gives a start up for any signal: this one asks for the configuration
				// of now, and the one that was being started does when that cannot be read. The
				// old one stays the way back, given up on its own start too.
				goingBack = false
				ctx = deprecated.ContextWithCollector(service.ExtendContext(globalCtx))
				options, err = readConfigAndMerge(ctx)
				if err != nil {
					log.Error(E.Cause(err, "reload service"))
					options, err = decodeOptions(ctx, content)
				}
			case len(running) == 0 || goingBack:
				return createErr
			default:
				log.Error(E.Cause(createErr, "reload service: the new configuration does not start, going back to the old one"))
				ctx = deprecated.ContextWithCollector(service.ExtendContext(globalCtx))
				options, err = decodeOptions(ctx, running)
				goingBack = true
			}
			if err != nil {
				return E.Errors(createErr, err)
			}
			continue
		}
		running, goingBack = content, false
		runtimeDebug.FreeOSMemory()
		for {
			var stop bool
			select {
			case <-stopSignals:
				stop = true
			case <-reloadSignals:
				err = check()
				if err != nil {
					log.Error(E.Cause(err, "reload service"))
					continue
				}
			}
			cancel()
			closeCtx, closed := context.WithCancel(context.Background())
			go closeMonitor(closeCtx)
			err = instance.Close()
			closed()
			if stop {
				if err != nil {
					log.Error(E.Cause(err, "sing-box did not closed properly"))
				}
				return nil
			}
			break
		}
		ctx = deprecated.ContextWithCollector(service.ExtendContext(globalCtx))
		options, err = readConfigAndMerge(ctx)
		if err != nil {
			// changed since the check
			log.Error(E.Cause(err, "reload service: going back to the old configuration"))
			options, err = decodeOptions(ctx, running)
			if err != nil {
				return err
			}
			goingBack = true
		}
	}
}

// decodeOptions reads a configuration that was read before: a start may have changed the
// options made of it.
func decodeOptions(ctx context.Context, content json.RawMessage) (option.Options, error) {
	options, err := json.UnmarshalExtendedContext[option.Options](ctx, content)
	if err != nil {
		return option.Options{}, E.Cause(err, "decode the configuration again")
	}
	return options, nil
}

// pending takes a signal that came meanwhile and tells whether there was one.
func pending(signals <-chan os.Signal) bool {
	select {
	case <-signals:
		return true
	default:
		return false
	}
}

func closeMonitor(ctx context.Context) {
	time.Sleep(C.FatalStopTimeout)
	select {
	case <-ctx.Done():
		return
	default:
	}
	log.Fatal("sing-box did not close!")
}
