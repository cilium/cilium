// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package exporter

import (
	"context"
	"log/slog"

	"google.golang.org/protobuf/types/known/fieldmaskpb"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	"github.com/cilium/cilium/pkg/hubble/filters"
	"github.com/cilium/cilium/pkg/hubble/parser/fieldaggregate"
	"github.com/cilium/cilium/pkg/hubble/parser/fieldmask"
	"github.com/cilium/cilium/pkg/time"
)

// DefaultOptions specifies default values for Hubble exporter options.
var DefaultOptions = Options{
	newWriterFunc:  StdoutNoOpWriter,
	newEncoderFunc: JsonEncoder,
}

// Options stores all the configurations values for Hubble exporter.
type Options struct {
	AllowList, DenyList []*flowpb.FlowFilter
	FieldMask           fieldmask.FieldMask
	FieldAggregate      fieldaggregate.FieldAggregate
	OnExportEvent       []OnExportEvent

	// keep types that can't be marshalled as JSON private
	newWriterFunc       NewWriterFunc
	newEncoderFunc      NewEncoderFunc
	filters             *filters.BoundedFilters
	aggregationInterval time.Duration
}

// Option customizes the configuration of the hubble server.
type Option func(o *Options) error

// WithNewWriterFunc sets the constructor function for the export event writer.
func WithNewWriterFunc(newWriterFunc NewWriterFunc) Option {
	return func(o *Options) error {
		o.newWriterFunc = newWriterFunc
		return nil
	}
}

// WithNewEncoderFunc sets the constructor function for the exporter encoder.
func WithNewEncoderFunc(newEncoderFunc NewEncoderFunc) Option {
	return func(o *Options) error {
		o.newEncoderFunc = newEncoderFunc
		return nil
	}
}

// WithFilters sets the allow and deny list filters for the exporter, whose
// cost must fit in limit, filters.NoLimit for none.
func WithFilters(log *slog.Logger, allow, deny []*flowpb.FlowFilter, limit filters.Cost) Option {
	return func(o *Options) error {
		flowFilters, err := filters.FromProto(context.Background(), allow, deny, filters.DefaultFilters(log), limit)
		if err != nil {
			return err
		}
		o.filters = flowFilters
		return nil
	}
}

// WithFieldMask sets fieldmask for the exporter.
func WithFieldMask(paths []string) Option {
	return func(o *Options) error {
		fm, err := fieldmaskpb.New(&flowpb.Flow{}, paths...)
		if err != nil {
			return err
		}
		fieldMask, err := fieldmask.New(fm)
		if err != nil {
			return err
		}
		o.FieldMask = fieldMask
		return nil
	}
}

// WithFieldAggregate sets field aggregate for the exporter, specifying which fields to aggregate on.
func WithFieldAggregate(paths []string) Option {
	return func(o *Options) error {
		fma, err := fieldmaskpb.New(&flowpb.Flow{}, paths...)
		if err != nil {
			return err
		}
		fieldAggregate, err := fieldaggregate.New(fma)
		if err != nil {
			return err
		}
		o.FieldAggregate = fieldAggregate
		return nil
	}
}

// WithAggregationInterval sets the interval at which to aggregate events before exporting.
func WithAggregationInterval(interval time.Duration) Option {
	return func(o *Options) error {
		o.aggregationInterval = interval
		return nil
	}
}

// WithOnExportEvent registers an OnExportEvent hook on the exporter.
func WithOnExportEvent(onExportEvent OnExportEvent) Option {
	return func(o *Options) error {
		o.OnExportEvent = append(o.OnExportEvent, onExportEvent)
		return nil
	}
}

// WithOnExportEventFunc registers an OnExportEventFunc hook on the exporter.
func WithOnExportEventFunc(onExportEventFunc OnExportEventFunc) Option {
	return WithOnExportEvent(onExportEventFunc)
}

func (o *Options) Filters() *filters.BoundedFilters {
	return o.filters
}

func (o *Options) NewWriterFunc() NewWriterFunc {
	return o.newWriterFunc
}

func (o *Options) NewEncoderFunc() NewEncoderFunc {
	return o.newEncoderFunc
}
