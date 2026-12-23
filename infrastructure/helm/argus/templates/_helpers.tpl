{{- define "argus.labels" -}}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/name: argus
{{- end }}
{{- define "argus.podSecurity" -}}
runAsNonRoot: true
runAsUser: 10001
seccompProfile:
  type: RuntimeDefault
{{- end }}
{{- define "argus.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: ["ALL"]
{{- end }}
{{- define "argus.env" -}}
- name: ARGUS_PRODUCTION
  value: {{ ternary "1" "0" .Values.production | quote }}
- name: ARGUS_STAGING_REMEDIATION
  value: {{ ternary "1" "0" .Values.stagingRemediation | quote }}
- name: ARGUS_PUBLIC_DEMO
  value: "0"
{{- end }}
