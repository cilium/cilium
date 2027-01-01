package routeeffects

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/require"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/model"
)

func TestDirectResponseSupersedesFilterAndRedirect(t *testing.T) {
	route := model.HTTPRoute{
		HTTPFilterActivations: []model.HTTPFilterActivation{{Name: "auth"}},
		RequestHeaderFilter:   &model.HTTPHeaderFilter{HeadersToRemove: []string{"authorization"}},
		RequestRedirect:       &model.HTTPRequestRedirectFilter{},
		Rewrite:               &model.HTTPURLRewriteFilter{},
	}
	response := &model.DirectResponse{StatusCode: http.StatusForbidden}
	Apply([]HTTPRuleEffect{{DirectResponse: response}}, gatewayv1.HTTPProtocolType, &route)

	require.Equal(t, response, route.DirectResponse)
	require.Empty(t, route.HTTPFilterActivations)
	require.Nil(t, route.RequestHeaderFilter)
	require.Nil(t, route.RequestRedirect)
	require.Nil(t, route.Rewrite)
}
