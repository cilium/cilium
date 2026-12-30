{{/* Reuse a complete key pair only while the CA stored with it is unchanged. */}}
{{- define "hubble.tls.certData" -}}
{{- $auto := .root.Values.hubble.tls.auto -}}
{{- $ca := .root.commonCA.Cert | b64enc -}}
{{- $data := dict -}}
{{- if not $auto.forceRegenerate -}}
  {{- $data = (lookup "v1" "Secret" (include "cilium.namespace" .root) .name).data | default dict -}}
{{- end -}}
ca.crt:  {{ $ca }}
{{- if and (eq (index $data "ca.crt") $ca) (index $data "tls.crt") (index $data "tls.key") }}
tls.crt: {{ index $data "tls.crt" }}
tls.key: {{ index $data "tls.key" }}
{{- else }}
{{- $cert := genSignedCert .cn (.ip | default list) .dns ($auto.certValidityDuration | int) .root.commonCA }}
tls.crt: {{ $cert.Cert | b64enc }}
tls.key: {{ $cert.Key | b64enc }}
{{- end }}
{{- end -}}
