{{- define "tailvault.name" -}}{{ .Chart.Name }}{{- end -}}

{{- define "tailvault.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}{{ .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else -}}{{ printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" }}{{- end -}}
{{- end -}}

{{- define "tailvault.labels" -}}
app.kubernetes.io/name: {{ include "tailvault.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{- end -}}

{{- define "tailvault.selector" -}}
app.kubernetes.io/name: {{ include "tailvault.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "tailvault.image" -}}
{{- if .Values.image.digest -}}{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- else -}}{{ .Values.image.repository }}:{{ .Values.image.tag }}{{- end -}}
{{- end -}}

{{- define "tailvault.pvc" -}}
{{- if .Values.persistence.existingClaim -}}{{ .Values.persistence.existingClaim }}{{- else -}}{{ include "tailvault.fullname" . }}-data{{- end -}}
{{- end -}}

{{/* Settings shared by the server and backup containers. */}}
{{- define "tailvault.commonEnv" -}}
- name: TAILVAULT_KEYD_URL
  value: {{ required "keyd.url is required" .Values.keyd.url | quote }}
- name: TAILVAULT_TAG_SERVER
  value: {{ .Values.tags.server | quote }}
- name: TAILVAULT_TAG_KEYD
  value: {{ .Values.tags.keyd | quote }}
- name: TAILVAULT_CAP_PREFIX
  value: {{ .Values.capPrefix | quote }}
{{- if .Values.keyd.pin }}
- name: TAILVAULT_KEYD_PIN
  value: {{ .Values.keyd.pin | quote }}
{{- end }}
{{- end -}}
