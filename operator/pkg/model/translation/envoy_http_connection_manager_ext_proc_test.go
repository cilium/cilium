// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package translation

import (
	"testing"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/filters/http/ext_proc/v3"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"k8s.io/utils/ptr"

	"github.com/cilium/cilium/operator/pkg/model"
)

func TestBuildExtProcExtensionRefHTTPFilter(t *testing.T) {
	tests := map[string]struct {
		mode        *model.ExtProcProcessingMode
		timeout     *time.Duration
		wantMode    *extprocv3.ProcessingMode
		wantTimeout *durationpb.Duration
	}{
		"omitted options": {},
		"explicit empty mode and zero timeout": {
			mode:        &model.ExtProcProcessingMode{},
			timeout:     ptr.To(time.Duration(0)),
			wantMode:    &extprocv3.ProcessingMode{},
			wantTimeout: durationpb.New(0),
		},
		"configured options": {
			mode: &model.ExtProcProcessingMode{
				RequestHeaderMode:   model.ExtProcHeaderModeSend,
				ResponseHeaderMode:  model.ExtProcHeaderModeSkip,
				RequestBodyMode:     model.ExtProcBodyModeBufferedPartial,
				ResponseBodyMode:    model.ExtProcBodyModeStreamed,
				RequestTrailerMode:  model.ExtProcHeaderModeSkip,
				ResponseTrailerMode: model.ExtProcHeaderModeSend,
			},
			timeout: ptr.To(3 * time.Second),
			wantMode: &extprocv3.ProcessingMode{
				RequestHeaderMode:   extprocv3.ProcessingMode_SEND,
				ResponseHeaderMode:  extprocv3.ProcessingMode_SKIP,
				RequestBodyMode:     extprocv3.ProcessingMode_BUFFERED_PARTIAL,
				ResponseBodyMode:    extprocv3.ProcessingMode_STREAMED,
				RequestTrailerMode:  extprocv3.ProcessingMode_SKIP,
				ResponseTrailerMode: extprocv3.ProcessingMode_SEND,
			},
			wantTimeout: durationpb.New(3 * time.Second),
		},
		"disabled and unknown modes use protobuf defaults": {
			mode: &model.ExtProcProcessingMode{
				RequestHeaderMode: "unknown",
				RequestBodyMode:   model.ExtProcBodyModeNone,
				ResponseBodyMode:  "unknown",
			},
			wantMode: &extprocv3.ProcessingMode{},
		},
	}

	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			filter := buildExtProcExtensionRefHTTPFilter(model.ExtensionRefFilter{
				Name: "filters-team/dotted.ext-proc",
				Backend: &model.Backend{
					Namespace: "processors",
					Name:      "processor-service",
					Port:      &model.BackendPort{Port: 9001},
				},
				ProcessingMode: tt.mode,
				MessageTimeout: tt.timeout,
			})
			require.Equal(t, "envoy.filters.http.ext_proc/filters-team/dotted.ext-proc", filter.GetName())
			config := &extprocv3.ExternalProcessor{}
			require.NoError(t, filter.GetTypedConfig().UnmarshalTo(config))
			require.Equal(t, "ext-proc:processors:processor-service:9001", config.GetGrpcService().GetEnvoyGrpc().GetClusterName())
			require.Equal(t, "processor-service:9001", config.GetGrpcService().GetEnvoyGrpc().GetAuthority())
			require.Equal(t, "ceepf.filters_2dteam.dotted_2eext_2dproc.", config.GetStatPrefix())
			require.Equal(t, extprocv3.ExternalProcessor_RETAIN, config.GetRouteCacheAction())
			require.False(t, config.GetFailureModeAllow())
			require.False(t, config.GetAllowModeOverride())
			require.True(t, proto.Equal(tt.wantMode, config.GetProcessingMode()), "unexpected processing mode: %v", config.GetProcessingMode())
			require.True(t, proto.Equal(tt.wantTimeout, config.GetMessageTimeout()), "unexpected message timeout: %v", config.GetMessageTimeout())
		})
	}
}

func TestExtProcStatPrefixDistinguishesDotsAndHyphens(t *testing.T) {
	require.NotEqual(t, extProcStatPrefix("default/foo-bar"), extProcStatPrefix("default/foo.bar"))
}
