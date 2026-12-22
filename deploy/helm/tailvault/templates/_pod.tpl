{{/* Pod-level pieces shared by the Deployment and the first-boot init Job. */}}
{{- define "tailvault.podSecurity" -}}
automountServiceAccountToken: false
securityContext:
  runAsNonRoot: true
  runAsUser: 65532
  runAsGroup: 65532
  fsGroup: 65532
  seccompProfile:
    type: RuntimeDefault
{{- with .Values.imagePullSecrets }}
imagePullSecrets:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- end -}}

{{- define "tailvault.serverEnv" -}}
- name: TAILVAULT_DATA
  value: /data
- name: TAILVAULT_TAILNET_MODE
  value: tsnet
- name: TAILVAULT_TS_HOSTNAME
  value: {{ .Values.tsnet.hostname | quote }}
- name: TAILVAULT_TS_TAGS
  value: {{ .Values.tags.server | quote }}
{{- if .Values.tsnet.ephemeral }}
- name: TAILVAULT_TS_EPHEMERAL
  value: "true"
{{- end }}
{{- with .Values.tsnet.controlURL }}
- name: TAILVAULT_TS_CONTROL_URL
  value: {{ . | quote }}
{{- end }}
{{- if .Values.tsnet.mountAuthKey }}
- name: TAILVAULT_TS_AUTHKEY_FILE
  value: /run/secrets/tailscale/{{ .Values.tsnet.authKeySecret.key }}
{{- end }}
- name: TAILVAULT_OPERATORS
  value: {{ join "," (required "operators must list at least one tailnet login" .Values.operators) | quote }}
{{ include "tailvault.commonEnv" . }}
{{- end -}}

{{- define "tailvault.serverVolumes" -}}
- name: data
  persistentVolumeClaim:
    claimName: {{ include "tailvault.pvc" . }}
- name: tmp
  emptyDir: {medium: Memory, sizeLimit: 64Mi}
{{- if .Values.tsnet.mountAuthKey }}
- name: ts-authkey
  secret:
    secretName: {{ .Values.tsnet.authKeySecret.name | quote }}
    defaultMode: 0440
{{- end }}
{{- end -}}

{{- define "tailvault.serverMounts" -}}
- {name: data, mountPath: /data}
- {name: tmp, mountPath: /tmp}
{{- if .Values.tsnet.mountAuthKey }}
- {name: ts-authkey, mountPath: /run/secrets/tailscale, readOnly: true}
{{- end }}
{{- end -}}
