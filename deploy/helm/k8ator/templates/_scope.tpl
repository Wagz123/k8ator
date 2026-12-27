{{/*
One explicit list always selects the original scoped mode, including when an
older release is upgraded with --reuse-values. With no list the default is
dynamic discovery. Neither the chart nor release values contain a snapshot.
*/}}
{{- define "k8ator.mode" -}}
{{- if not (kindIs "slice" .Values.watchNamespaces) -}}
  {{- fail "watchNamespaces must be an array" -}}
{{- end -}}
{{- if .Values.watchNamespaces -}}
  scoped
{{- else -}}
  {{- if not (kindIs "bool" .Values.quickstart) }}{{ fail "quickstart must be true or false" }}{{ end -}}
  {{- ternary "quickstart" "inventory" .Values.quickstart -}}
{{- end -}}
{{- end -}}

{{/*
Run once from rbac.yaml. Validate the controller's location separately from
runtime namespace discovery. An offline 'helm template' has no live API.
*/}}
{{- define "k8ator.validateScope" -}}
{{- $mode := include "k8ator.mode" . -}}
{{- $ns := .Release.Namespace -}}
{{- if or (eq $ns "default") (eq $ns "openshift") (regexMatch "^(kube|openshift|cattle)-" $ns) -}}
  {{- if lookup "v1" "Namespace" "" "default" -}}
    {{- fail "Install K8ator in a dedicated namespace, for example -n k8ator-system --create-namespace" -}}
  {{- end -}}
{{- end -}}
{{- if ne $mode "scoped" -}}
  {{- range $option := list "privateHandoffs" "workloadPolicies" "fileOwnerNamespaces" "rawDeviceOwnerNamespaces" "fileWorkerServiceAccount" "probeWorkerServiceAccount" "verifySELinuxLabels" "bulkVolumeInventory" "cloneDrivers" "parallelDrivers" "sharedFilesystems" -}}
    {{- if get $.Values $option -}}
      {{- fail (printf "%s requires an explicit nonempty watchNamespaces list" $option) -}}
    {{- end -}}
  {{- end -}}
  {{- if .Values.smbCoordinator.enabled }}{{ fail "smbCoordinator requires explicit watchNamespaces" }}{{ end -}}

  {{/*
  A reset of Helm values must not silently convert a scoped controller to
  cluster-wide access or remove an active controller's write permissions.
  Acknowledge only the intended revision, so --reuse-values cannot approve
  the next transition by accident. Releases before discovery have no mode.
  */}}
  {{- if .Release.IsUpgrade -}}
    {{- $existing := lookup "apps/v1" "Deployment" $ns "k8ator-controller" -}}
    {{- $prior := "unknown" -}}
    {{- if $existing -}}
      {{- $prior = "scoped" -}}
      {{- range $existing.spec.template.spec.containers -}}
        {{- if eq .name "controller" -}}
          {{- range .env -}}
            {{- if eq .name "K8ATOR_DISCOVERY" }}{{ $prior = .value }}{{ end -}}
          {{- end -}}
        {{- end -}}
      {{- end -}}
    {{- else if not (lookup "v1" "Namespace" "" "default") -}}
      {{- /* No API server for helm template --is-upgrade. No changes are applied. */ -}}
      {{- $prior = $mode -}}
    {{- end -}}
    {{- if and (ne $prior $mode) (ne (int (default 0 .Values.confirmScopeChangeForRevision)) (int .Release.Revision)) -}}
      {{- fail (printf "Changing from %s to %s changes access across the cluster. Preserve the existing watchNamespaces and reviewed values. For an intentional change, resolve active work, review the new grants and explicitly set confirmScopeChangeForRevision=%d for this upgrade." $prior $mode (int .Release.Revision)) -}}
    {{- end -}}
  {{- end -}}
{{- end -}}
{{- end -}}
