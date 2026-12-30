package hooksinstall

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	paseoPluginID       = "aperture-policy"
	paseoManifestFile   = "paseo-plugin.json"
	paseoServerFile     = "index.server.ts"
	maxPaseoConfigBytes = 4 * 1024 * 1024
	maxPaseoPluginBytes = 2 * 1024 * 1024
	paseoPluginManifest = "{\n  \"id\": \"aperture-policy\",\n  \"name\": \"Aperture Policy\",\n  \"description\": \"Aperture decision and prompt-secret hooks\",\n  \"requirements\": {\n    \"paseo\": \">=0.22.4\"\n  }\n}\n"
)

func paseoBaseHome(home string) string {
	if strings.TrimSpace(home) != "" {
		return home
	}
	if runtime.GOOS == "windows" {
		if base := strings.TrimSpace(os.Getenv("USERPROFILE")); base != "" {
			return base
		}
	}
	if base := strings.TrimSpace(os.Getenv("HOME")); base != "" {
		return base
	}
	if base := strings.TrimSpace(os.Getenv("USERPROFILE")); base != "" {
		return base
	}
	base, _ := os.UserHomeDir()
	return base
}

// paseoHomeDir mirrors resolvePaseoHome: a blank PASEO_HOME counts as unset,
// non-blank values expand "~"/"~/" and resolve relative to the working
// directory, and the default is ~/.paseo.
func paseoHomeDir(home string) string {
	raw := os.Getenv("PASEO_HOME")
	if strings.TrimSpace(raw) == "" {
		raw = "~/.paseo"
	}
	base := paseoBaseHome(home)
	if raw == "~" && base != "" {
		raw = base
	} else if strings.HasPrefix(raw, "~/") && base != "" {
		raw = filepath.Join(base, raw[2:])
	}
	if !filepath.IsAbs(raw) {
		if abs, err := filepath.Abs(raw); err == nil {
			raw = abs
		}
	}
	if raw == "" {
		return ""
	}
	return filepath.Clean(raw)
}

func paseoConfigPath(home string) string {
	base := paseoHomeDir(home)
	if base == "" {
		return ""
	}
	return filepath.Join(base, "config.json")
}

func paseoPluginDir(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "hooks", paseoPluginID)
}

func paseoPluginManifestPath(configPath string) string {
	return filepath.Join(paseoPluginDir(configPath), paseoManifestFile)
}

func paseoPluginServerPath(configPath string) string {
	return filepath.Join(paseoPluginDir(configPath), paseoServerFile)
}

func buildPaseoPlugin(endpoint, tokenFile string) string {
	decideB64 := base64.StdEncoding.EncodeToString([]byte(endpoint + "/decide"))
	promptB64 := base64.StdEncoding.EncodeToString([]byte(endpoint + "/scan-prompt"))
	tokenB64 := base64.StdEncoding.EncodeToString([]byte(tokenFile))
	return "// " + marker + `
import http from 'node:http'
import https from 'node:https'
import { readFileSync } from 'node:fs'

const ENDPOINT_DECIDE = Buffer.from('` + decideB64 + `', 'base64').toString('utf8')
const ENDPOINT_PROMPT = Buffer.from('` + promptB64 + `', 'base64').toString('utf8')
const TOKEN_FILE = Buffer.from('` + tokenB64 + `', 'base64').toString('utf8')
const HOST_AGENT = 'paseo:default'
const MAX_REASON = 400

function cap(value) {
  const text = String(value == null ? '' : value)
  return text.length > MAX_REASON ? text.slice(0, MAX_REASON) : text
}

function authHeaders() {
  const headers = { 'Content-Type': 'application/json' }
  try {
    const token = readFileSync(TOKEN_FILE, 'utf8').trim()
    if (token) headers.Authorization = 'Bearer ' + token
  } catch {}
  return headers
}

function post(urlString, payload) {
  return new Promise((resolve, reject) => {
    let url
    try { url = new URL(urlString) } catch (error) { reject(error); return }
    const transport = url.protocol === 'https:' ? https : http
    const body = Buffer.from(JSON.stringify(payload), 'utf8')
    const headers = authHeaders()
    headers['Content-Length'] = String(body.length)
    const req = transport.request(url, { method: 'POST', headers, timeout: 10000 }, (res) => {
      let data = ''
      res.setEncoding('utf8')
      res.on('data', (chunk) => {
        if (data.length < 1048576) data += chunk
      })
      res.on('end', () => {
        if (res.statusCode < 200 || res.statusCode >= 300) {
          reject(new Error('Aperture endpoint ' + res.statusCode))
          return
        }
        try { resolve(JSON.parse(data)) } catch (error) { reject(error) }
      })
    })
    req.on('timeout', () => req.destroy(new Error('timeout')))
    req.on('error', reject)
    req.end(body)
  })
}

function commandValue(value) {
  if (typeof value === 'string') return value.trim()
  if (Array.isArray(value)) {
    const parts = value.map((part) => (typeof part === 'string' ? part : String(part)))
    if (parts.length >= 3) {
      for (let i = 1; i < parts.length - 1; i += 1) {
        const p = parts[i].trim()
        if (p.startsWith('-') && p.toLowerCase().includes('c')) {
          return parts.slice(i + 1).join(' ').trim()
        }
      }
    }
    return parts.join(' ').trim()
  }
  return ''
}

function extractCommand(obj) {
  if (!obj || typeof obj !== 'object') return ''
  for (const key of ['command', 'cmd', 'script', 'commandLine', 'command_line', 'shell_command']) {
    if (Object.prototype.hasOwnProperty.call(obj, key)) {
      const cmd = commandValue(obj[key])
      if (cmd) return cmd
    }
  }
  return ''
}

function extractTarget(obj) {
  if (!obj || typeof obj !== 'object') return ''
  for (const key of ['file_path', 'filePath', 'path', 'absolute_path', 'notebook_path', 'target_file', 'source_path', 'destination_path']) {
    const value = obj[key]
    if (typeof value === 'string' && value) return value
  }
  for (const key of ['paths', 'file_paths', 'files']) {
    const values = obj[key]
    if (!Array.isArray(values)) continue
    for (const item of values) {
      if (typeof item === 'string' && item) return item
      if (item && typeof item === 'object') {
        for (const p of ['file_path', 'filePath', 'path']) {
          if (typeof item[p] === 'string' && item[p]) return item[p]
        }
      }
    }
  }
  if (Array.isArray(obj.edits)) {
    for (const item of obj.edits) {
      if (!item || typeof item !== 'object') continue
      for (const p of ['file_path', 'filePath', 'path']) {
        if (typeof item[p] === 'string' && item[p]) return item[p]
      }
    }
  }
  for (const key of ['input', 'patch', 'patch_text']) {
    const value = obj[key]
    if (typeof value !== 'string') continue
    for (const line of value.split(/\r?\n/)) {
      for (const prefix of ['*** Add File: ', '*** Update File: ', '*** Delete File: ', '*** Move to: ']) {
        if (line.startsWith(prefix)) return line.slice(prefix.length).trim()
      }
    }
  }
  return ''
}

function parseObject(value) {
  if (value && typeof value === 'object' && !Array.isArray(value)) return value
  if (typeof value === 'string') {
    try {
      const parsed = JSON.parse(value)
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) return parsed
    } catch {}
  }
  return {}
}

function permissionPayload(request) {
  const detail = parseObject(request && request.detail)
  const input = parseObject(request && request.input)
  let command = ''
  let target = ''
  if (detail.type === 'shell') command = commandValue(detail.command)
  if (!command) command = extractCommand(detail)
  if (!command) command = extractCommand(input)
  if (detail.type === 'read' || detail.type === 'edit' || detail.type === 'write') {
    if (typeof detail.filePath === 'string' && detail.filePath) target = detail.filePath
  }
  if (!target) target = extractTarget(detail)
  if (!target) target = extractTarget(input)
  if (detail.type === 'unknown') {
    const nested = parseObject(detail.input)
    if (!command) command = extractCommand(nested)
    if (!target) target = extractTarget(nested)
  }
  let toolName = request && typeof request.name === 'string' ? request.name : ''
  if (!toolName && request && request.mcp && typeof request.mcp === 'object') {
    const server = typeof request.mcp.server === 'string' ? request.mcp.server : ''
    const tool = typeof request.mcp.tool === 'string' ? request.mcp.tool : ''
    toolName = [server, tool].filter(Boolean).join('/')
  }
  return { toolName: toolName || 'tool', command, targetPath: target }
}

async function decide(toolName, command, targetPath) {
  const response = await post(ENDPOINT_DECIDE, {
    agentId: HOST_AGENT,
    toolName: typeof toolName === 'string' ? toolName : '',
    toolClass: '',
    riskSignals: [],
    command: typeof command === 'string' ? command : '',
    targetPath: typeof targetPath === 'string' ? targetPath : '',
  })
  if (!response || typeof response !== 'object') throw new Error('invalid decision')
  let decision = typeof response.decision === 'string' ? response.decision : 'hold'
  if (decision !== 'allow' && decision !== 'hold' && decision !== 'block') decision = 'hold'
  if (decision === 'allow') return { allow: true, reason: '' }
  let reason = 'Aperture ' + (response.rule !== undefined && response.rule !== null ? String(response.rule) : '')
  if (decision === 'hold') {
    reason += ': held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry'
  }
  return { allow: false, reason: cap(reason) }
}

async function scanPrompt(prompt) {
  const response = await post(ENDPOINT_PROMPT, { prompt })
  if (!response || typeof response !== 'object' || response.decision !== 'hold') return ''
  const patterns = Array.isArray(response.patterns)
    ? response.patterns.slice(0, 5).map((item) => String(item)).join(',')
    : ''
  return cap('Aperture: credential-shaped content in prompt (' + patterns + '). Remove the secret or vault it first: aperture-sensor secrets vault-push')
}

async function guard(toolName, command, targetPath, fallback) {
  let result
  try {
    result = await decide(toolName, command, targetPath)
  } catch {
    throw new Error(fallback)
  }
  if (!result.allow) throw new Error(result.reason || fallback)
}

export default function contribute(server) {
  let modern = false
  try {
    server.addHook('agent.message.before', async (event) => {
      try {
        const request = event && event.request
        if (!request || typeof request !== 'object') return { type: 'allow' }
        const source = typeof request.source === 'string' ? request.source : ''
        if (source !== 'user' && source !== 'queue') return { type: 'allow' }
        const text = typeof request.text === 'string' ? request.text : ''
        if (!text) return { type: 'allow' }
        const reason = await scanPrompt(text)
        if (reason) return { type: 'deny', message: reason }
        return { type: 'allow' }
      } catch {
        return { type: 'allow' }
      }
    })
    modern = true
  } catch {}

  server.addHook('command.run.before', async (event) => {
    const request = event && event.request && typeof event.request === 'object' ? event.request : {}
    const command = typeof request.command === 'string' ? request.command.trim() : ''
    if (!command) return
    await guard('bash', command, '', 'Aperture endpoint unreachable - fail closed')
  })

  server.addHook('terminal.create.before', async (event) => {
    const request = event && event.request && typeof event.request === 'object' ? event.request : {}
    const parts = []
    if (typeof request.command === 'string' && request.command) parts.push(request.command)
    if (Array.isArray(request.args)) {
      for (const arg of request.args) {
        if (typeof arg === 'string' && arg) parts.push(arg)
      }
    }
    if (typeof request.input === 'string' && request.input) parts.push(request.input)
    const command = parts.join(' ').trim()
    if (!command) return
    await guard('bash', command, '', 'Aperture endpoint unreachable - fail closed')
  })

  if (modern) {
    server.addHook('agent.permission.before', async (event) => {
      try {
        const request = event && event.request
        if (!request || typeof request !== 'object') return { type: 'passthrough' }
        if (request.kind !== 'tool' && request.kind !== 'other') return { type: 'passthrough' }
        const payload = permissionPayload(request)
        const result = await decide(payload.toolName, payload.command, payload.targetPath)
        if (result.allow) return { type: 'allow' }
        return { type: 'deny', message: result.reason }
      } catch {
        return { type: 'deny', message: 'Aperture endpoint unreachable - fail closed' }
      }
    })
  } else {
    server.on('agent.permission_requested', async (event, context) => {
      try {
        const request = event && event.request
        if (!request || typeof request !== 'object') return
        if (request.kind !== 'tool' && request.kind !== 'other') return
        let result
        try {
          const payload = permissionPayload(request)
          result = await decide(payload.toolName, payload.command, payload.targetPath)
        } catch {
          result = { allow: false, reason: 'Aperture endpoint unreachable - fail closed' }
        }
        const paseo = context && context.paseo ? context.paseo : null
        const handle = paseo && paseo.agents && typeof paseo.agents.ref === 'function' && event.agent && event.agent.id
          ? paseo.agents.ref(event.agent.id)
          : null
        if (!handle || typeof handle.respondToPermission !== 'function') return
        if (result.allow) {
          await handle.respondToPermission({
            requestId: request.id,
            response: { behavior: 'allow' },
          })
        } else {
          await handle.respondToPermission({
            requestId: request.id,
            response: { behavior: 'deny', message: result.reason || 'Aperture denied permission - fail closed' },
          })
        }
      } catch {}
    })
  }
  return () => {}
}
`
}

func readPaseoFile(path string, maxBytes int64, what string) ([]byte, bool, error) {
	info, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, true, fmt.Errorf("hooks: existing %s is not a regular file, refusing to touch", what)
	}
	if info.Size() > maxBytes {
		return nil, true, fmt.Errorf("hooks: existing %s exceeds %d bytes, refusing to touch", what, maxBytes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, true, err
	}
	return data, true, nil
}

func checkPaseoPluginDirForWrite(pluginDir string) error {
	hooksDir := filepath.Dir(pluginDir)
	if info, err := os.Lstat(hooksDir); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			return fmt.Errorf("hooks: existing %s is not a directory, refusing to touch", hooksDir)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	info, err := os.Lstat(pluginDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("hooks: existing %s is not a directory, refusing to touch", pluginDir)
	}
	entries, err := os.ReadDir(pluginDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if name != paseoManifestFile && name != paseoServerFile {
			return fmt.Errorf("hooks: existing %s contains unexpected file %q, refusing to touch", pluginDir, name)
		}
		full := filepath.Join(pluginDir, name)
		fi, err := os.Lstat(full)
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return fmt.Errorf("hooks: existing %s is not a regular file, refusing to touch", full)
		}
	}
	if data, exists, err := readPaseoFile(filepath.Join(pluginDir, paseoServerFile), maxPaseoPluginBytes, "Paseo hook plugin"); err != nil {
		return err
	} else if exists && !containsMarker(string(data)) {
		return fmt.Errorf("hooks: existing %s is not Aperture-managed, refusing to overwrite", filepath.Join(pluginDir, paseoServerFile))
	}
	if data, exists, err := readPaseoFile(filepath.Join(pluginDir, paseoManifestFile), maxPaseoPluginBytes, "Paseo plugin manifest"); err != nil {
		return err
	} else if exists {
		var manifest map[string]any
		if json.Unmarshal(data, &manifest) != nil || manifest["id"] != paseoPluginID {
			return fmt.Errorf("hooks: existing %s is not the Aperture plugin manifest, refusing to overwrite", filepath.Join(pluginDir, paseoManifestFile))
		}
	}
	return nil
}

func validatePaseoConfig(doc map[string]any) error {
	if v, exists := doc["version"]; exists {
		n, ok := v.(float64)
		if !ok || n != 1 {
			return fmt.Errorf("hooks: existing Paseo config.json has an unsupported version; refusing to touch")
		}
	}
	if raw, exists := doc["pluginsEnabled"]; exists {
		if _, ok := raw.(bool); !ok {
			return fmt.Errorf("hooks: existing Paseo config.json has a non-boolean pluginsEnabled; refusing to touch")
		}
	}
	if raw, exists := doc["plugins"]; exists {
		plugins, ok := raw.(map[string]any)
		if !ok {
			return fmt.Errorf("hooks: existing Paseo config.json has a non-object plugins value; refusing to touch")
		}
		for id, entry := range plugins {
			if _, ok := entry.(map[string]any); !ok {
				return fmt.Errorf("hooks: existing Paseo config.json has a non-object plugin entry %q; refusing to touch", id)
			}
		}
	}
	return nil
}

func loadPaseoConfig(path string) (map[string]any, []byte, bool, error) {
	data, exists, err := readPaseoFile(path, maxPaseoConfigBytes, path)
	if err != nil {
		return nil, nil, exists, err
	}
	if !exists {
		return map[string]any{}, nil, false, nil
	}
	var anyDoc any
	if err := json.Unmarshal(data, &anyDoc); err != nil {
		return nil, data, true, fmt.Errorf("hooks: existing Paseo config.json is malformed, refusing to touch: %w", err)
	}
	doc, ok := anyDoc.(map[string]any)
	if !ok || doc == nil {
		return nil, data, true, fmt.Errorf("hooks: existing Paseo config.json must contain a JSON object, refusing to touch")
	}
	if err := validatePaseoConfig(doc); err != nil {
		return nil, data, true, err
	}
	return doc, data, true, nil
}

func paseoEntryMatches(entry any, pluginDir string) bool {
	m, ok := entry.(map[string]any)
	if !ok {
		return false
	}
	source, _ := m["source"].(string)
	path, _ := m["path"].(string)
	return source == "directory" && strings.TrimSpace(path) != "" &&
		filepath.Clean(path) == filepath.Clean(pluginDir)
}

func writePaseoRawOpt(path string, data []byte, dryRun bool) (bool, error) {
	existing, exists, err := readPaseoFile(path, maxPaseoPluginBytes, path)
	if err != nil {
		return false, err
	}
	if exists && string(existing) == string(data) {
		return false, nil
	}
	if dryRun {
		return true, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return false, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".aperture-hook-*")
	if err != nil {
		return false, err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return false, err
	}
	return true, nil
}

func InstallPaseo(configPath, endpoint, tokenFile string) error {
	_, err := installPaseoOpt(configPath, endpoint, tokenFile, false)
	return err
}

func installPaseoOpt(configPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	if strings.TrimSpace(configPath) == "" {
		return false, fmt.Errorf("hooks: Paseo config path is empty")
	}
	pluginDir := paseoPluginDir(configPath)
	if err := checkPaseoPluginDirForWrite(pluginDir); err != nil {
		return false, err
	}
	doc, _, exists, err := loadPaseoConfig(configPath)
	if err != nil {
		return false, err
	}
	plugins := map[string]any{}
	if raw, ok := doc["plugins"].(map[string]any); ok {
		plugins = raw
	}
	if entry, ok := plugins[paseoPluginID]; ok && !paseoEntryMatches(entry, pluginDir) {
		return false, fmt.Errorf("hooks: existing Paseo config.json has a conflicting aperture-policy plugin entry; refusing to touch")
	}
	if !exists && len(doc) == 0 {
		doc["version"] = float64(1)
	}
	doc["pluginsEnabled"] = true
	plugins[paseoPluginID] = map[string]any{
		"source":   "directory",
		"path":     pluginDir,
		"enabled":  true,
		"required": true,
	}
	doc["plugins"] = plugins

	pluginData := []byte(buildPaseoPlugin(endpoint, tokenFile))
	manifestData := []byte(paseoPluginManifest)
	pluginChanged, err := writePaseoRawOpt(paseoPluginServerPath(configPath), pluginData, dryRun)
	if err != nil {
		return false, err
	}
	manifestChanged, err := writePaseoRawOpt(paseoPluginManifestPath(configPath), manifestData, dryRun)
	if err != nil {
		return false, err
	}
	configChanged, err := writeDocOpt(configPath, doc, dryRun)
	if err != nil {
		return false, err
	}
	return pluginChanged || manifestChanged || configChanged, nil
}

func UninstallPaseo(configPath string) error {
	if strings.TrimSpace(configPath) == "" {
		return fmt.Errorf("hooks: Paseo config path is empty")
	}
	pluginDir := paseoPluginDir(configPath)
	serverPath := paseoPluginServerPath(configPath)
	manifestPath := paseoPluginManifestPath(configPath)
	doc, _, exists, err := loadPaseoConfig(configPath)
	if err != nil {
		return err
	}
	plugins := map[string]any{}
	if raw, ok := doc["plugins"].(map[string]any); ok {
		plugins = raw
	}
	if entry, ok := plugins[paseoPluginID]; ok && !paseoEntryMatches(entry, pluginDir) {
		return fmt.Errorf("hooks: existing Paseo config.json has a conflicting aperture-policy plugin entry; refusing to touch")
	}
	if data, serverExists, err := readPaseoFile(serverPath, maxPaseoPluginBytes, "Paseo hook plugin"); err != nil {
		return err
	} else if serverExists && !containsMarker(string(data)) {
		return fmt.Errorf("hooks: %s is not Aperture-managed, refusing to remove", serverPath)
	}
	if data, manifestExists, err := readPaseoFile(manifestPath, maxPaseoPluginBytes, "Paseo plugin manifest"); err != nil {
		return err
	} else if manifestExists {
		var manifest map[string]any
		if json.Unmarshal(data, &manifest) != nil || manifest["id"] != paseoPluginID {
			return fmt.Errorf("hooks: %s is not the Aperture plugin manifest, refusing to remove", manifestPath)
		}
	}
	if exists {
		delete(plugins, paseoPluginID)
		if len(plugins) == 0 {
			delete(doc, "plugins")
		} else {
			doc["plugins"] = plugins
		}
		if _, err := writeDocOpt(configPath, doc, false); err != nil {
			return err
		}
	}
	if _, serverExists, _ := readPaseoFile(serverPath, maxPaseoPluginBytes, "Paseo hook plugin"); serverExists {
		if err := os.Remove(serverPath); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	if _, manifestExists, _ := readPaseoFile(manifestPath, maxPaseoPluginBytes, "Paseo plugin manifest"); manifestExists {
		if err := os.Remove(manifestPath); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	_ = os.Remove(pluginDir)
	_ = os.Remove(filepath.Dir(pluginDir))
	return nil
}

func paseoStatus(configPath string) (bool, []string, error) {
	if strings.TrimSpace(configPath) == "" {
		return false, []string{"Paseo config path is empty"}, nil
	}
	doc, _, exists, err := loadPaseoConfig(configPath)
	if err != nil {
		return false, []string{err.Error()}, nil
	}
	if !exists {
		return false, []string{"config file does not exist"}, nil
	}
	pluginDir := paseoPluginDir(configPath)
	var warnings []string
	configInstalled := false
	if enabled, _ := doc["pluginsEnabled"].(bool); !enabled {
		warnings = append(warnings, "Paseo plugins are globally disabled (pluginsEnabled is not true)")
	}
	plugins, _ := doc["plugins"].(map[string]any)
	if entry, ok := plugins[paseoPluginID]; !ok {
		warnings = append(warnings, "aperture-policy plugin entry missing from config")
	} else if !paseoEntryMatches(entry, pluginDir) {
		warnings = append(warnings, "conflicting aperture-policy plugin entry present in config")
	} else {
		m := entry.(map[string]any)
		enabled, _ := doc["pluginsEnabled"].(bool)
		entryEnabled := true
		if v, ok := m["enabled"].(bool); ok {
			entryEnabled = v
		}
		required, _ := m["required"].(bool)
		if !entryEnabled {
			warnings = append(warnings, "aperture-policy plugin entry is disabled")
		}
		if !required {
			warnings = append(warnings, "aperture-policy plugin entry is not required (host failures would fail open)")
		}
		configInstalled = enabled && entryEnabled && required
	}
	pluginInstalled := false
	parent := filepath.Dir(pluginDir)
	if info, err := os.Lstat(parent); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
			warnings = append(warnings, fmt.Sprintf("existing %s is not a directory; refusing to touch", parent))
		} else if serverData, serverExists, err := readPaseoFile(paseoPluginServerPath(configPath), maxPaseoPluginBytes, "Paseo hook plugin"); err != nil {
			warnings = append(warnings, err.Error())
		} else if manifestData, manifestExists, err := readPaseoFile(paseoPluginManifestPath(configPath), maxPaseoPluginBytes, "Paseo plugin manifest"); err != nil {
			warnings = append(warnings, err.Error())
		} else if !serverExists {
			warnings = append(warnings, "hook plugin file does not exist")
		} else if !containsMarker(string(serverData)) {
			warnings = append(warnings, "foreign Paseo hook plugin file present; refusing to touch")
		} else if !manifestExists {
			warnings = append(warnings, "plugin manifest file does not exist")
		} else {
			var manifest map[string]any
			if json.Unmarshal(manifestData, &manifest) != nil || manifest["id"] != paseoPluginID {
				warnings = append(warnings, "foreign Paseo plugin manifest present; refusing to touch")
			} else {
				pluginInstalled = true
			}
		}
	} else if !os.IsNotExist(err) {
		warnings = append(warnings, err.Error())
	} else {
		warnings = append(warnings, "hook plugin directory does not exist")
	}
	if configInstalled && pluginInstalled && len(warnings) == 0 {
		return true, nil, nil
	}
	if configInstalled != pluginInstalled {
		warnings = append([]string{"Paseo hooks are partially installed"}, warnings...)
	}
	return false, warnings, nil
}
