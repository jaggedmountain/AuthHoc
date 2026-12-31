{{/* Resources are named for the app, not the chart: "authhoc", or "<release>-authhoc". */}}
{{- define "authhoc.name" -}}
{{- default "authhoc" .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{- define "authhoc.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := include "authhoc.name" . }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{- define "authhoc.selectorLabels" -}}
app.kubernetes.io/name: {{ include "authhoc.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "authhoc.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{ include "authhoc.selectorLabels" . }}
app.kubernetes.io/version: {{ .Values.image.tag | default .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "authhoc.image" -}}
{{- printf "%s:%s" .Values.image.repository (.Values.image.tag | default .Chart.AppVersion) }}
{{- end }}

{{/* The Secret holding the connection string and data-at-rest key: the user's, or the chart's. */}}
{{- define "authhoc.secretName" -}}
{{- .Values.existingSecret | default (include "authhoc.fullname" .) }}
{{- end }}

{{/* Whether the chart creates that Secret: only when it has something to put in it. */}}
{{- define "authhoc.createSecret" -}}
{{- if and (not .Values.existingSecret) (or .Values.database.connectionString .Values.dataAtRest.encryptionKey) }}true{{ end }}
{{- end }}

{{/* In-memory: no connection string anywhere, or a memory:// one. Each pod then has a database of its own. */}}
{{- define "authhoc.inMemory" -}}
{{- if and (not .Values.existingSecret) (or (not .Values.database.connectionString) (hasPrefix "memory://" .Values.database.connectionString)) }}true{{ end }}
{{- end }}

{{- define "authhoc.seedConfigMap" -}}
{{- .Values.seed.existingConfigMap | default (printf "%s-seed" (include "authhoc.fullname" .)) }}
{{- end }}

{{- define "authhoc.probePath" -}}
{{- printf "%s%s" (trimSuffix "/" (toString (.Values.config.PathBase | default ""))) .Values.probes.path }}
{{- end }}

{{/* Configurations that cannot work, refused at render time rather than discovered in a crash loop. */}}
{{- define "authhoc.validate" -}}
{{- $memory := include "authhoc.inMemory" . }}
{{- if and $memory (gt (int .Values.replicaCount) 1) }}
{{- fail "replicaCount > 1 needs a real database: the in-memory one belongs to a single pod, so replicas would each issue tokens the others cannot validate. Set database.connectionString or existingSecret." }}
{{- end }}
{{- if and $memory .Values.initJob.enabled }}
{{- fail "initJob needs a real database: against the in-memory one it would migrate and seed a database that disappears when the job ends." }}
{{- end }}
{{- if and (not $memory) (not .Values.existingSecret) (not .Values.dataAtRest.encryptionKey) }}
{{- fail "dataAtRest.encryptionKey is required with a real database (the app refuses to start without it). Generate one with: openssl rand -base64 32" }}
{{- end }}
{{- if and .Values.seed.enabled (gt (int .Values.replicaCount) 1) (not .Values.initJob.enabled) }}
{{- fail "A seed with replicaCount > 1 needs initJob.enabled=true, so the seed is applied once per release instead of by every replica at once." }}
{{- end }}
{{- if and .Values.seed.enabled (not .Values.seed.existingConfigMap) (empty .Values.seed.content) }}
{{- fail "seed.enabled is set but there is no seed: give seed.content or seed.existingConfigMap." }}
{{- end }}
{{- $hosts := toString (.Values.config.AllowedHosts | default "*") }}
{{- if and (not (contains "*" $hosts)) (not .Values.probes.host) }}
{{- fail "config.AllowedHosts lists hosts, so the app rejects the kubelet's probes (addressed to the pod IP). Set probes.host to one of them." }}
{{- end }}
{{- end }}

{{/*
Environment shared by the server and the init job: the two secrets, and the seed when the caller passes withSeed.
Called with (dict "ctx" $ "withSeed" bool "secretName" name); the init job passes its own hook-scoped Secret.
*/}}
{{- define "authhoc.env" -}}
{{- $ := .ctx }}
{{- $secret := .secretName | default (include "authhoc.secretName" $) }}
- name: Database__ConnectionString
  {{- if or $.Values.existingSecret $.Values.database.connectionString }}
  valueFrom:
    secretKeyRef:
      name: {{ $secret }}
      key: {{ $.Values.secretKeys.connectionString }}
  {{- else }}
  value: memory://authhoc
  {{- end }}
{{- if or $.Values.existingSecret $.Values.dataAtRest.encryptionKey }}
- name: DataAtRest__EncryptionKey
  valueFrom:
    secretKeyRef:
      name: {{ $secret }}
      key: {{ $.Values.secretKeys.encryptionKey }}
      {{- if $.Values.existingSecret }}
      # Optional in a Secret we didn't write: an in-memory connection needs no key, and a real one without it
      # stops the app with a message saying how to generate one.
      optional: true
      {{- end }}
{{- end }}
{{- if and .withSeed $.Values.seed.enabled }}
- name: Seed__File
  value: /etc/authhoc/seed/seed.json
{{- end }}
{{- with $.Values.extraEnv }}
{{ toYaml . }}
{{- end }}
{{- end }}

{{/* Volumes for the seed and the secrets it refers to. Called with (dict "ctx" $ "withSeed" bool "configMap" name). */}}
{{- define "authhoc.seedVolumes" -}}
{{- $ := .ctx }}
{{- if and .withSeed $.Values.seed.enabled }}
- name: seed
  configMap:
    name: {{ .configMap | default (include "authhoc.seedConfigMap" $) }}
{{- with $.Values.seed.clientSecrets.existingSecret }}
- name: client-secrets
  secret:
    secretName: {{ . }}
{{- end }}
{{- end }}
{{- end }}

{{- define "authhoc.seedVolumeMounts" -}}
{{- $ := .ctx }}
{{- if and .withSeed $.Values.seed.enabled }}
- name: seed
  mountPath: /etc/authhoc/seed
  readOnly: true
{{- if $.Values.seed.clientSecrets.existingSecret }}
- name: client-secrets
  mountPath: /run/secrets
  readOnly: true
{{- end }}
{{- end }}
{{- end }}
