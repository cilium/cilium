// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Hubble

package filters

import (
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	flowpb "github.com/cilium/cilium/api/v1/flow"
	v1 "github.com/cilium/cilium/pkg/hubble/api/v1"
	"github.com/cilium/cilium/pkg/monitor/api"
)

func TestHTTPFilters(t *testing.T) {
	httpFlow := func(http *flowpb.HTTP) *v1.Event {
		return &v1.Event{
			Event: &flowpb.Flow{
				EventType: &flowpb.CiliumEventType{
					Type: api.MessageTypeAccessLog,
				},
				L7: &flowpb.Layer7{
					Record: &flowpb.Layer7_Http{
						Http: http,
					},
				}},
		}
	}

	type args struct {
		f  []*flowpb.FlowFilter
		ev []*v1.Event
	}

	tests := []struct {
		name            string
		args            args
		wantErr         bool
		wantErrContains string
		want            []bool
	}{
		// status code filters
		{
			name: "status code full",
			args: args{
				f: []*flowpb.FlowFilter{
					{
						HttpStatusCode: []string{"200", "302"},
						EventType:      []*flowpb.EventTypeFilter{{Type: api.MessageTypeAccessLog}},
					},
				},
				ev: []*v1.Event{
					httpFlow(&flowpb.HTTP{Code: 200}),
					httpFlow(&flowpb.HTTP{Code: 302}),
					httpFlow(&flowpb.HTTP{Code: 404}),
					httpFlow(&flowpb.HTTP{Code: 500}),
				},
			},
			want: []bool{
				true,
				true,
				false,
				false,
			},
			wantErr: false,
		},
		{
			name: "status code prefix",
			args: args{
				f: []*flowpb.FlowFilter{
					{
						HttpStatusCode: []string{"40+", "5+"},
						EventType:      []*flowpb.EventTypeFilter{{Type: api.MessageTypeAccessLog}},
					},
				},
				ev: []*v1.Event{
					httpFlow(&flowpb.HTTP{Code: 302}),
					httpFlow(&flowpb.HTTP{Code: 400}),
					httpFlow(&flowpb.HTTP{Code: 404}),
					httpFlow(&flowpb.HTTP{Code: 410}),
					httpFlow(&flowpb.HTTP{Code: 004}),
					httpFlow(&flowpb.HTTP{Code: 500}),
					httpFlow(&flowpb.HTTP{Code: 501}),
					httpFlow(&flowpb.HTTP{Code: 510}),
					httpFlow(&flowpb.HTTP{Code: 050}),
				},
			},
			want: []bool{
				false,
				true,
				true,
				false,
				false,
				true,
				true,
				true,
				false,
			},
			wantErr: false,
		},
		{
			name: "invalid data",
			args: args{
				f: []*flowpb.FlowFilter{
					{
						HttpStatusCode: []string{"200"},
						EventType:      []*flowpb.EventTypeFilter{{Type: api.MessageTypeAccessLog}},
					},
				},
				ev: []*v1.Event{
					{Event: &flowpb.Flow{}},
					httpFlow(&flowpb.HTTP{}),
					httpFlow(&flowpb.HTTP{Code: 777}),
				},
			},
			want: []bool{
				false,
				false,
				false,
			},
			wantErr: false,
		},
		{
			name: "invalid empty filter",
			args: args{
				f: []*flowpb.FlowFilter{
					{
						HttpStatusCode: []string{""},
						EventType:      []*flowpb.EventTypeFilter{{Type: api.MessageTypeAccessLog}},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "invalid catch-all prefix",
			args: args{
				f: []*flowpb.FlowFilter{
					{
						HttpStatusCode: []string{"+"},
						EventType:      []*flowpb.EventTypeFilter{{Type: api.MessageTypeAccessLog}},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "invalid status code",
			args: args{
				f: []*flowpb.FlowFilter{
					{
						HttpStatusCode: []string{"909"},
						EventType:      []*flowpb.EventTypeFilter{{Type: api.MessageTypeAccessLog}},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "invalid status code text",
			args: args{
				f: []*flowpb.FlowFilter{
					{
						HttpStatusCode: []string{"HTTP 200 OK"},
						EventType:      []*flowpb.EventTypeFilter{{Type: api.MessageTypeAccessLog}},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "invalid status code prefix",
			args: args{
				f: []*flowpb.FlowFilter{
					{
						HttpStatusCode: []string{"3++"},
						EventType:      []*flowpb.EventTypeFilter{{Type: api.MessageTypeAccessLog}},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "invalid status code prefix",
			args: args{
				f: []*flowpb.FlowFilter{
					{
						HttpStatusCode: []string{"3+0"},
						EventType:      []*flowpb.EventTypeFilter{{Type: api.MessageTypeAccessLog}},
					},
				},
			},
			wantErr: true,
		},
		{
			name: "empty event type filter",
			args: args{
				f: []*flowpb.FlowFilter{
					{
						HttpStatusCode: []string{"200"},
						EventType:      []*flowpb.EventTypeFilter{},
					},
				},
				ev: []*v1.Event{
					httpFlow(&flowpb.HTTP{Code: 200}),
				},
			},
			want: []bool{
				true,
			},
			wantErr: false,
		},
		{
			name: "compatible event type filter",
			args: args{
				f: []*flowpb.FlowFilter{
					{
						HttpStatusCode: []string{"200"},
						EventType: []*flowpb.EventTypeFilter{
							{Type: api.MessageTypeAccessLog},
							{Type: api.MessageTypeTrace},
						},
					},
				},
				ev: []*v1.Event{
					httpFlow(&flowpb.HTTP{Code: 200}),
				},
			},
			want: []bool{
				true,
			},
			wantErr: false,
		},
		// method filters
		{
			name: "basic http method filter",
			args: args{
				f: []*flowpb.FlowFilter{
					{
						HttpMethod: []string{"GET"},
						EventType: []*flowpb.EventTypeFilter{
							{Type: api.MessageTypeAccessLog},
							{Type: api.MessageTypeTrace},
						},
					},
					{
						HttpMethod: []string{"POST"},
						EventType: []*flowpb.EventTypeFilter{
							{Type: api.MessageTypeAccessLog},
							{Type: api.MessageTypeTrace},
						},
					},
				},
				ev: []*v1.Event{
					httpFlow(&flowpb.HTTP{Method: "gEt"}),
				},
			},
			want: []bool{
				true,
				false,
			},
			wantErr: false,
		},
		{
			name: "http method wrong type",
			args: args{
				f: []*flowpb.FlowFilter{
					{
						HttpMethod: []string{"GET"},
						EventType: []*flowpb.EventTypeFilter{
							{Type: api.MessageTypeTrace},
						},
					},
				},
				ev: []*v1.Event{
					httpFlow(&flowpb.HTTP{Method: "gEt"}),
				},
			},
			wantErr:         true,
			wantErrContains: "http method requires the event type filter",
		},
		{
			name: "http method wrong type",
			args: args{
				f: []*flowpb.FlowFilter{
					{
						HttpMethod: []string{"PUT"},
						EventType: []*flowpb.EventTypeFilter{
							{Type: api.MessageTypeAccessLog},
							{Type: api.MessageTypeTrace},
						},
					},
					{
						HttpMethod: []string{"POST"},
						EventType: []*flowpb.EventTypeFilter{
							{Type: api.MessageTypeAccessLog},
							{Type: api.MessageTypeTrace},
						},
					},
				},
				ev: []*v1.Event{
					httpFlow(&flowpb.HTTP{Method: "DELETE"}),
				},
			},
			want: []bool{
				false,
				false,
			},
		},
		// path filters
		{
			name: "path full",
			args: args{
				f: []*flowpb.FlowFilter{
					{
						HttpPath:  []string{"/docs/[a-z]+", "/post/\\d+"},
						EventType: []*flowpb.EventTypeFilter{{Type: api.MessageTypeAccessLog}},
					},
				},
				ev: []*v1.Event{
					httpFlow(&flowpb.HTTP{Url: "/docs/"}),
					httpFlow(&flowpb.HTTP{Url: "/docs/tutorial/"}),
					httpFlow(&flowpb.HTTP{Url: "/post/"}),
					httpFlow(&flowpb.HTTP{Url: "/post/0"}),
					httpFlow(&flowpb.HTTP{Url: "/post/slug"}),
					httpFlow(&flowpb.HTTP{Url: "/post/123?key=value"}),
					httpFlow(&flowpb.HTTP{Url: "/slug"}),
				},
			},
			want: []bool{
				false,
				true,
				false,
				true,
				false,
				true,
				false,
			},
			wantErr: false,
		},
		// URL filters
		{
			name: "url simple",
			args: args{
				f: []*flowpb.FlowFilter{
					{
						HttpUrl:   []string{"cilium.io"},
						EventType: []*flowpb.EventTypeFilter{{Type: api.MessageTypeAccessLog}},
					},
				},
				ev: []*v1.Event{
					httpFlow(&flowpb.HTTP{Url: "http://example.com/"}),
					httpFlow(&flowpb.HTTP{Url: "http://cilium.io/docs/"}),
					httpFlow(&flowpb.HTTP{Url: "https://cilium.io/"}),
					httpFlow(&flowpb.HTTP{Url: "https://not.cilium.io/"}),
					httpFlow(&flowpb.HTTP{Url: "https://cilium.example.com/"}),
				},
			},
			want: []bool{
				false,
				true,
				true,
				true,
				false,
			},
			wantErr: false,
		},
		{
			name: "url complete",
			args: args{
				f: []*flowpb.FlowFilter{
					{
						HttpUrl:   []string{"^http://cilium.io/$"},
						EventType: []*flowpb.EventTypeFilter{{Type: api.MessageTypeAccessLog}},
					},
				},
				ev: []*v1.Event{
					httpFlow(&flowpb.HTTP{Url: "http://example.com/"}),
					httpFlow(&flowpb.HTTP{Url: "http://cilium.io/docs/"}),
					httpFlow(&flowpb.HTTP{Url: "http://cilium.io/"}),
				},
			},
			want: []bool{
				false,
				false,
				true,
			},
			wantErr: false,
		},
		{
			name: "url full",
			args: args{
				f: []*flowpb.FlowFilter{
					{
						HttpUrl:   []string{"^http://cilium.io/docs/[a-z]+$", "^http://example.com/post/\\d+"},
						EventType: []*flowpb.EventTypeFilter{{Type: api.MessageTypeAccessLog}},
					},
				},
				ev: []*v1.Event{
					httpFlow(&flowpb.HTTP{Url: "http://example.com/post/12"}),
					httpFlow(&flowpb.HTTP{Url: "http://example.com/post/125?key=value"}),
					httpFlow(&flowpb.HTTP{Url: "http://cilium.io/post/125?key=value"}),
					httpFlow(&flowpb.HTTP{Url: "http://cilium.io/docs/example"}),
					httpFlow(&flowpb.HTTP{Url: "http://cilium.io/docs/example/1243"}),
					httpFlow(&flowpb.HTTP{Url: "http://cilium.io/"}),
					httpFlow(&flowpb.HTTP{Url: "http://example.com/docs/post"}),
				},
			},
			want: []bool{
				true,
				true,
				false,
				true,
				false,
				false,
				false,
			},
			wantErr: false,
		},
		{
			name: "url/path mix ",
			args: args{
				f: []*flowpb.FlowFilter{
					{
						HttpUrl:   []string{"^http://cilium.io", "^http://example.com/post"},
						HttpPath:  []string{"^/docs/[a-z]+", "^/post/\\d+"},
						EventType: []*flowpb.EventTypeFilter{{Type: api.MessageTypeAccessLog}},
					},
				},
				ev: []*v1.Event{
					httpFlow(&flowpb.HTTP{Url: "http://example.com/post/12"}),
					httpFlow(&flowpb.HTTP{Url: "http://example.com/post/125?key=value"}),
					httpFlow(&flowpb.HTTP{Url: "http://cilium.io/post/125?key=value"}),
					httpFlow(&flowpb.HTTP{Url: "http://cilium.io/docs/example"}),
					httpFlow(&flowpb.HTTP{Url: "http://cilium.io/"}),
					httpFlow(&flowpb.HTTP{Url: "http://example.com/docs/post"}),
					httpFlow(&flowpb.HTTP{Url: "http://example.org/post/12"}),
				},
			},
			want: []bool{
				true,
				true,
				true,
				true,
				false,
				false,
				false,
			},
			wantErr: false,
		},
		{
			name: "invalid uri",
			args: args{
				f: []*flowpb.FlowFilter{
					{
						HttpPath:  []string{"/post/\\d+"},
						EventType: []*flowpb.EventTypeFilter{{Type: api.MessageTypeAccessLog}},
					},
				},
				ev: []*v1.Event{
					httpFlow(&flowpb.HTTP{Url: "/post/0"}),
					httpFlow(&flowpb.HTTP{Url: "?/post/0"}),
				},
			},
			want: []bool{
				true,
				false,
			},
			wantErr: false,
		},
		{
			name: "invalid path filter",
			args: args{
				f: []*flowpb.FlowFilter{
					{
						HttpPath:  []string{"("},
						EventType: []*flowpb.EventTypeFilter{{Type: api.MessageTypeAccessLog}},
					},
				},
			},
			wantErr: true,
		},
		// headers filters
		{
			name: "http headers match",
			args: args{
				f: []*flowpb.FlowFilter{
					{
						HttpHeader: []*flowpb.HTTPHeader{
							{Key: "Content", Value: "foo"},
						},
						EventType: []*flowpb.EventTypeFilter{
							{Type: api.MessageTypeAccessLog},
							{Type: api.MessageTypeTrace},
						},
					},
				},
				ev: []*v1.Event{
					httpFlow(&flowpb.HTTP{Headers: []*flowpb.HTTPHeader{{Key: "Content", Value: "foo"}}}),
				},
			},
			want: []bool{
				true,
			},
		},
		{
			name: "http headers no match",
			args: args{
				f: []*flowpb.FlowFilter{
					{
						HttpHeader: []*flowpb.HTTPHeader{
							{Key: "Content", Value: "foo"},
						},
						EventType: []*flowpb.EventTypeFilter{
							{Type: api.MessageTypeAccessLog},
							{Type: api.MessageTypeTrace},
						},
					},
				},
				ev: []*v1.Event{
					httpFlow(&flowpb.HTTP{Headers: []*flowpb.HTTPHeader{{Key: "Content", Value: "bar"}}}),
				},
			},
			want: []bool{
				false,
			},
		},
		{
			name: "http headers multiple with only one match",
			args: args{
				f: []*flowpb.FlowFilter{
					{
						HttpHeader: []*flowpb.HTTPHeader{
							{Key: "Cache-control", Value: "no-store"},
						},
						EventType: []*flowpb.EventTypeFilter{
							{Type: api.MessageTypeAccessLog},
							{Type: api.MessageTypeTrace},
						},
					},
				},
				ev: []*v1.Event{
					httpFlow(&flowpb.HTTP{Headers: []*flowpb.HTTPHeader{
						{Key: "Cache-control", Value: "no-cache"},
						{Key: "Cache-control", Value: "no-store"},
					}}),
				},
			},
			want: []bool{
				true,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fl, err := buildFilterList(t.Context(), tt.args.f, unlimitedBudget(), []OnBuildFilter{&HTTPFilter{}})
			if (err != nil) != tt.wantErr {
				t.Errorf(`"%s" error = %v, wantErr %v`, tt.name, err, tt.wantErr)
				return
			}
			if err != nil {
				if tt.wantErrContains != "" {
					if !strings.Contains(err.Error(), tt.wantErrContains) {
						t.Errorf(
							`"%s" error does not contain "%s"`,
							err.Error(), tt.wantErrContains,
						)
					}
				}
				return
			}
			for i, ev := range tt.args.ev {
				if got := fl.MatchOne(ev); got != tt.want[i] {
					t.Errorf("\"%s\" got %d = %v, want %v", tt.name, i, got, tt.want[i])
				}
			}
		})
	}
}

// BenchmarkParseRequestURI measures url.ParseRequestURI, which the HTTP path
// filter calls on each evaluation, on a typical URL and on URLs of about
// httpURLLength characters whose path, query or escapes take most of them. It
// backs httpURLParseCost. Run it with BenchmarkFieldCost/verdict/entries=1,
// the Cost unit, when changing httpURLParseCost.
func BenchmarkParseRequestURI(b *testing.B) {
	const host = "http://backend.default.svc.cluster.local:8080"
	// longURL returns host and prefix followed by as many whole copies of
	// element as fit in httpURLLength characters, so that no escape is cut.
	longURL := func(prefix, element string) string {
		copies := (httpURLLength - len(host) - len(prefix)) / len(element)
		return host + prefix + strings.Repeat(element, copies)
	}
	urls := []struct {
		name string
		url  string
	}{
		{name: "typical", url: host + "/api/v1/orders/12345?include=items&limit=50"},
		{name: "long-path", url: longURL("/", "segment/")},
		{name: "long-query", url: longURL("/api?", "key=value&")},
		{name: "long-escapes", url: longURL("/", "%41%42/")},
	}
	for _, u := range urls {
		_, err := url.ParseRequestURI(u.url)
		require.NoError(b, err, "parsing %q", u.url)
		b.Run(u.name, func(b *testing.B) {
			for b.Loop() {
				_, _ = url.ParseRequestURI(u.url)
			}
		})
	}
}

// BenchmarkHTTPHeaderFilterCost measures the HTTP header filter against a
// flow none of whose headers the entries match, for each number of flow
// headers, kind of flow header keys and number of entries in
// fieldCostEntries. It backs httpHeaderCount: the filter compares each entry
// with each header of the flow, and compares the values too when the keys are
// the same. 100 headers of the same key is the worst case Envoy accepts by
// default. Run it with BenchmarkFieldCost/verdict/entries=1, the Cost unit,
// when changing httpHeaderCount.
func BenchmarkHTTPHeaderFilterCost(b *testing.B) {
	const value = "6f1c2a9e-3b7d-4c8a-9e5f-0d1b2c3a4e5f"
	// entry has the same key length as the distinct keys, and a value that
	// differs from the flow's in its last byte, so that each comparison
	// compares whole strings.
	entry := &flowpb.HTTPHeader{Key: "X-Request-Id", Value: "6f1c2a9e-3b7d-4c8a-9e5f-0d1b2c3a4e5X"}
	keys := []struct {
		name string
		key  func(i int) string
	}{
		{name: "distinct", key: func(i int) string { return fmt.Sprintf("X-Header-%03d", i) }},
		{name: "same", key: func(int) string { return entry.Key }},
	}
	for _, flowHeaders := range []int{10, httpHeaderCount, 100} {
		for _, k := range keys {
			headers := make([]*flowpb.HTTPHeader, flowHeaders)
			for i := range headers {
				headers[i] = &flowpb.HTTPHeader{Key: k.key(i), Value: value}
			}
			ev := &v1.Event{Event: &flowpb.Flow{L7: &flowpb.Layer7{Record: &flowpb.Layer7_Http{Http: &flowpb.HTTP{Headers: headers}}}}}
			for _, n := range fieldCostEntries {
				b.Run(fmt.Sprintf("headers=%d/keys=%s/entries=%d", flowHeaders, k.name, n), func(b *testing.B) {
					runFilterBenchmark(b, repeated(&flowpb.FlowFilter{HttpHeader: []*flowpb.HTTPHeader{entry}}, n), []*v1.Event{ev})
				})
			}
		}
	}
}
