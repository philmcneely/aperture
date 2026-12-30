package hooksinstall

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"go.yaml.in/yaml/v3"
)

const (
	dshPluginFile     = "aperture-policy.mjs"
	dshPluginID       = "aperture-policy"
	maxDshPatchBytes  = 1 * 1024 * 1024
	maxDshPluginBytes = 2 * 1024 * 1024
)

func dshExpandHome(home, raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if raw == "~" {
		if home != "" {
			raw = home
		}
	} else if strings.HasPrefix(raw, "~/") || strings.HasPrefix(raw, `~\`) {
		if home != "" {
			raw = filepath.Join(home, raw[2:])
		}
	}
	if !filepath.IsAbs(raw) {
		if abs, err := filepath.Abs(raw); err == nil {
			raw = abs
		}
	}
	return filepath.Clean(raw)
}

// dshHomeDir mirrors resolveDshHome: DSH_HOME when non-empty after trimming,
// with tilde expansion and relative resolution, otherwise ~/.dsh.
func dshHomeDir(home string) string {
	if override := dshExpandHome(home, os.Getenv("DSH_HOME")); override != "" {
		return override
	}
	base := strings.TrimSpace(home)
	if base == "" {
		base = strings.TrimSpace(os.Getenv("HOME"))
	}
	if base == "" {
		base, _ = os.UserHomeDir()
	}
	if base == "" {
		return ""
	}
	return filepath.Clean(filepath.Join(base, ".dsh"))
}

func dshPatchPath(home string) string {
	base := dshHomeDir(home)
	if base == "" {
		return ""
	}
	return filepath.Join(base, "cordis.patch.yml")
}

func dshPluginPath(patchPath string) string {
	return filepath.Join(filepath.Dir(patchPath), "hooks", dshPluginFile)
}

func buildDshPlugin(endpoint, tokenFile string) string {
	decideB64 := base64.StdEncoding.EncodeToString([]byte(endpoint + "/decide"))
	promptB64 := base64.StdEncoding.EncodeToString([]byte(endpoint + "/scan-prompt"))
	tokenB64 := base64.StdEncoding.EncodeToString([]byte(tokenFile))
	return "// " + marker + `
import http from 'node:http'
import { readFileSync } from 'node:fs'

export const name = 'aperture-policy'
export const inject = []

const MARKER = 'aperture-decision-hook'
const ENDPOINT_DECIDE = Buffer.from('` + decideB64 + `', 'base64').toString('utf8')
const ENDPOINT_PROMPT = Buffer.from('` + promptB64 + `', 'base64').toString('utf8')
const TOKEN_FILE = Buffer.from('` + tokenB64 + `', 'base64').toString('utf8')

function _headers() {
  const headers = { 'Content-Type': 'application/json' }
  try {
    const token = readFileSync(TOKEN_FILE, 'utf8').trim()
    if (token) headers.Authorization = 'Bearer ' + token
  } catch {}
  return headers
}

function _post(urlString, payload) {
  return new Promise((resolve, reject) => {
    const url = new URL(urlString)
    const body = Buffer.from(JSON.stringify(payload), 'utf8')
    const headers = _headers()
    headers['Content-Length'] = String(body.length)
    const req = http.request(url, { method: 'POST', headers, timeout: 10000 }, (res) => {
      let data = ''
      res.setEncoding('utf8')
      res.on('data', (chunk) => {
        if (data.length < 1048576) data += chunk
      })
      res.on('end', () => {
        try { resolve(JSON.parse(data)) } catch (error) { reject(error) }
      })
    })
    req.on('timeout', () => req.destroy(new Error('timeout')))
    req.on('error', reject)
    req.end(body)
  })
}

function _cmd(value) {
  if (typeof value === 'string') return value
  if (Array.isArray(value)) {
    const parts = value.map((x) => typeof x === 'string' ? x : String(x))
    if (parts.length >= 3) {
      for (let i = 1; i < parts.length - 1; i += 1) {
        const p = parts[i].trim()
        if (p.startsWith('-') && p.toLowerCase().includes('c')) return parts.slice(i + 1).join(' ')
      }
    }
    return parts.join(' ')
  }
  return ''
}

function _command(tool, args) {
  const lower = String(tool || '').toLowerCase()
  if (!['bash', 'pwsh', 'powershell', 'shell', 'exec_command', 'local_shell'].includes(lower)) return ''
  for (const key of ['command', 'cmd', 'commandLine', 'command_line', 'shell_command']) {
    if (Object.prototype.hasOwnProperty.call(args, key)) {
      const cmd = _cmd(args[key])
      if (cmd) return cmd
    }
  }
  return ''
}

function _target(args) {
  for (const key of ['file_path', 'filePath', 'path', 'absolute_path', 'notebook_path', 'target_file', 'source_path', 'destination_path']) {
    const v = args[key]
    if (typeof v === 'string' && v) return v
  }
  for (const key of ['paths', 'file_paths', 'files']) {
    const v = args[key]
    if (Array.isArray(v)) {
      for (const item of v) {
        if (typeof item === 'string' && item) return item
        if (item && typeof item === 'object') {
          for (const p of ['file_path', 'filePath', 'path']) {
            if (typeof item[p] === 'string' && item[p]) return item[p]
          }
        }
      }
    }
  }
  const edits = args.edits
  if (Array.isArray(edits)) {
    for (const item of edits) {
      if (!item || typeof item !== 'object') continue
      for (const p of ['file_path', 'filePath', 'path']) {
        if (typeof item[p] === 'string' && item[p]) return item[p]
      }
    }
  }
  for (const key of ['input', 'patch', 'patch_text']) {
    const v = args[key]
    if (typeof v === 'string') {
      for (const line of v.split(/\r?\n/)) {
        for (const prefix of ['*** Add File: ', '*** Update File: ', '*** Delete File: ', '*** Move to: ']) {
          if (line.startsWith(prefix)) return line.slice(prefix.length).trim()
        }
      }
    }
  }
  return ''
}

async function _decide(toolName, args) {
  try {
    const payload = {
      agentId: 'deepseek-harness:default',
      toolName: typeof toolName === 'string' ? toolName : '',
      toolClass: '',
      riskSignals: [],
      command: _command(toolName, args),
      targetPath: _target(args),
    }
    const r = await _post(ENDPOINT_DECIDE, payload)
    const dec = r && typeof r === 'object' ? r.decision : 'hold'
    if (dec === 'allow') return null
    let reason = 'Aperture ' + String(r && r.rule !== undefined ? r.rule : '')
    if (dec === 'hold') reason += ': held for owner approval (STEP_UP) - approve in the Aperture dashboard, then retry'
    return reason
  } catch {
    return 'Aperture endpoint unreachable - fail closed'
  }
}

async function _scanPrompt(prompt) {
  try {
    const r = await _post(ENDPOINT_PROMPT, { prompt })
    return Boolean(r && typeof r === 'object' && r.decision === 'hold')
  } catch {
    return false
  }
}

export function apply(ctx) {
  ctx.on('tools/pre-execute', async (exec, next) => {
    try {
      const args = exec && typeof exec.arguments === 'object' && exec.arguments !== null ? exec.arguments : {}
      const reason = await _decide(exec ? exec.name : '', args)
      if (reason !== null) return { kind: 'deny', reason }
    } catch {
      return { kind: 'deny', reason: 'Aperture endpoint unreachable - fail closed' }
    }
    return next()
  })
  ctx.on('agent/pre-step', async (payload, next) => {
    try {
      const messages = payload && Array.isArray(payload.messages) ? payload.messages : []
      const texts = []
      for (const message of messages) {
        if (!message || message.role !== 'user' || !message.source || message.source.kind !== 'user') continue
        if (!Array.isArray(message.content)) continue
        for (const block of message.content) {
          if (block && block.type === 'text' && typeof block.text === 'string' && block.text) texts.push(block.text)
        }
      }
      if (texts.length > 0 && await _scanPrompt(texts.join('\n'))) return { kind: 'reject' }
    } catch {}
    return next()
  })
}
`
}

func emptyDshPatchDoc() *yaml.Node {
	return &yaml.Node{
		Kind:    yaml.DocumentNode,
		Content: []*yaml.Node{{Kind: yaml.SequenceNode, Tag: "!!seq"}},
	}
}

func dshPatchRoot(doc *yaml.Node) (*yaml.Node, error) {
	if doc == nil || len(doc.Content) == 0 {
		return nil, fmt.Errorf("hooks: existing DeepSeek Harness cordis.patch.yml must be a top-level YAML array, refusing to touch")
	}
	root := doc.Content[0]
	if root.Kind == yaml.ScalarNode && (root.Tag == "!!null" || strings.TrimSpace(root.Value) == "") {
		return nil, nil
	}
	if root.Kind != yaml.SequenceNode {
		return nil, fmt.Errorf("hooks: existing DeepSeek Harness cordis.patch.yml must be a top-level YAML array, refusing to touch")
	}
	for _, entry := range root.Content {
		if entry.Kind != yaml.MappingNode {
			return nil, fmt.Errorf("hooks: existing DeepSeek Harness cordis.patch.yml has a non-mapping patch entry, refusing to touch")
		}
		insert, ok := dshMapValue(entry, "insert")
		if !ok {
			continue
		}
		if insert.Kind != yaml.SequenceNode {
			return nil, fmt.Errorf("hooks: existing DeepSeek Harness cordis.patch.yml has a non-array insert value, refusing to touch")
		}
		for _, item := range insert.Content {
			if item.Kind != yaml.MappingNode {
				return nil, fmt.Errorf("hooks: existing DeepSeek Harness cordis.patch.yml has a non-mapping insert entry, refusing to touch")
			}
		}
	}
	return root, nil
}

func readDshPatch(patchPath string) (*yaml.Node, bool, error) {
	info, err := os.Lstat(patchPath)
	if os.IsNotExist(err) {
		return emptyDshPatchDoc(), false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, true, fmt.Errorf("hooks: existing %s is not a regular file, refusing to touch", patchPath)
	}
	if info.Size() > maxDshPatchBytes {
		return nil, true, fmt.Errorf("hooks: existing DeepSeek Harness cordis.patch.yml exceeds %d bytes, refusing to touch", maxDshPatchBytes)
	}
	data, err := os.ReadFile(patchPath)
	if err != nil {
		return nil, true, err
	}
	if strings.TrimSpace(string(data)) == "" {
		return emptyDshPatchDoc(), true, nil
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, true, fmt.Errorf("hooks: existing DeepSeek Harness cordis.patch.yml is malformed, refusing to touch: %w", err)
	}
	if doc.Kind == 0 || len(doc.Content) == 0 {
		return emptyDshPatchDoc(), true, nil
	}
	root, err := dshPatchRoot(&doc)
	if err != nil {
		return nil, true, err
	}
	if root == nil {
		return emptyDshPatchDoc(), true, nil
	}
	return &doc, true, nil
}

func dshMapValue(m *yaml.Node, key string) (*yaml.Node, bool) {
	if m == nil || m.Kind != yaml.MappingNode {
		return nil, false
	}
	for i := 0; i+1 < len(m.Content); i += 2 {
		k, v := m.Content[i], m.Content[i+1]
		if k.Kind == yaml.ScalarNode && k.Value == key {
			return v, true
		}
	}
	return nil, false
}

func dshScalarValue(m *yaml.Node, key string) string {
	v, ok := dshMapValue(m, key)
	if !ok || v.Kind != yaml.ScalarNode || v.Tag == "!!null" {
		return ""
	}
	return strings.TrimSpace(v.Value)
}

func dshNameMatches(name, pluginPath string) bool {
	name = strings.TrimSpace(name)
	if name == "" {
		return false
	}
	if filepath.Clean(name) == filepath.Clean(pluginPath) {
		return true
	}
	if strings.HasPrefix(name, "file://") {
		p := strings.TrimPrefix(name, "file://")
		if len(p) >= 3 && p[0] == '/' && p[2] == ':' {
			p = p[1:]
		}
		return filepath.Clean(filepath.FromSlash(p)) == filepath.Clean(pluginPath)
	}
	return false
}

func stripManagedDshPatch(doc *yaml.Node, pluginPath string) (bool, error) {
	root, err := dshPatchRoot(doc)
	if err != nil {
		return false, err
	}
	if root == nil {
		return false, nil
	}
	found := false
	keptEntries := make([]*yaml.Node, 0, len(root.Content))
	for _, entry := range root.Content {
		if id := dshScalarValue(entry, "id"); id == dshPluginID {
			return false, fmt.Errorf("hooks: existing DeepSeek Harness patch contains a foreign %s row; refusing to touch", dshPluginID)
		}
		removedFromEntry := false
		entryKeys := len(entry.Content) / 2
		for i := 0; i+1 < len(entry.Content); i += 2 {
			k, v := entry.Content[i], entry.Content[i+1]
			if k.Kind != yaml.ScalarNode || k.Value != "insert" || v.Kind != yaml.SequenceNode {
				continue
			}
			keptItems := make([]*yaml.Node, 0, len(v.Content))
			for _, item := range v.Content {
				id := dshScalarValue(item, "id")
				name := dshScalarValue(item, "name")
				idMatch := id == dshPluginID
				nameMatch := dshNameMatches(name, pluginPath)
				if idMatch || nameMatch {
					if idMatch && nameMatch {
						found = true
						removedFromEntry = true
						continue
					}
					return false, fmt.Errorf("hooks: existing DeepSeek Harness patch contains a conflicting %s entry; refusing to touch", dshPluginID)
				}
				keptItems = append(keptItems, item)
			}
			v.Content = keptItems
		}
		if removedFromEntry && entryKeys == 1 {
			if insert, ok := dshMapValue(entry, "insert"); ok && insert.Kind == yaml.SequenceNode && len(insert.Content) == 0 {
				continue
			}
		}
		keptEntries = append(keptEntries, entry)
	}
	root.Content = keptEntries
	return found, nil
}

func dshScalarNode(value string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value}
}

func dshMapNode(pairs ...*yaml.Node) *yaml.Node {
	return &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: pairs}
}

func dshPatchEntryNode(pluginPath string) *yaml.Node {
	item := dshMapNode(
		dshScalarNode("id"), dshScalarNode(dshPluginID),
		dshScalarNode("name"), dshScalarNode(pluginPath),
	)
	item.HeadComment = " " + marker
	insert := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq", Content: []*yaml.Node{item}}
	return dshMapNode(dshScalarNode("insert"), insert)
}

func encodeDshPatch(doc *yaml.Node) ([]byte, error) {
	var buf bytes.Buffer
	enc := yaml.NewEncoder(&buf)
	enc.SetIndent(2)
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	if err := enc.Close(); err != nil {
		return nil, err
	}
	out := buf.Bytes()
	if len(out) > 0 && out[len(out)-1] != '\n' {
		out = append(out, '\n')
	}
	return out, nil
}

func checkDshPluginDir(pluginPath string) error {
	dir := filepath.Dir(pluginPath)
	info, err := os.Lstat(dir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
		return fmt.Errorf("hooks: existing %s is not a directory, refusing to touch", dir)
	}
	return nil
}

func readDshPluginFile(pluginPath string) ([]byte, bool, error) {
	info, err := os.Lstat(pluginPath)
	if os.IsNotExist(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, true, fmt.Errorf("hooks: existing %s is not a regular file, refusing to touch", pluginPath)
	}
	if info.Size() > maxDshPluginBytes {
		return nil, true, fmt.Errorf("hooks: existing %s exceeds %d bytes, refusing to touch", pluginPath, maxDshPluginBytes)
	}
	data, err := os.ReadFile(pluginPath)
	if err != nil {
		return nil, true, err
	}
	return data, true, nil
}

func InstallDsh(patchPath, endpoint, tokenFile string) error {
	_, err := installDshOpt(patchPath, endpoint, tokenFile, false)
	return err
}

func installDshOpt(patchPath, endpoint, tokenFile string, dryRun bool) (bool, error) {
	if err := checkDshPluginDir(dshPluginPath(patchPath)); err != nil {
		return false, err
	}
	existingPlugin, existsPlugin, err := readDshPluginFile(dshPluginPath(patchPath))
	if err != nil {
		return false, err
	}
	if existsPlugin && !containsMarker(string(existingPlugin)) {
		return false, fmt.Errorf("hooks: existing %s is not Aperture-managed, refusing to overwrite", dshPluginPath(patchPath))
	}
	doc, _, err := readDshPatch(patchPath)
	if err != nil {
		return false, err
	}
	if _, err := stripManagedDshPatch(doc, dshPluginPath(patchPath)); err != nil {
		return false, err
	}
	root, err := dshPatchRoot(doc)
	if err != nil {
		return false, err
	}
	if root == nil {
		doc = emptyDshPatchDoc()
		root = doc.Content[0]
	}
	root.Content = append(root.Content, dshPatchEntryNode(dshPluginPath(patchPath)))
	patchData, err := encodeDshPatch(doc)
	if err != nil {
		return false, err
	}
	pluginChanged, err := writeRawOpt(dshPluginPath(patchPath), []byte(buildDshPlugin(endpoint, tokenFile)), dryRun)
	if err != nil {
		return false, err
	}
	patchChanged, err := writeRawOpt(patchPath, patchData, dryRun)
	if err != nil {
		return false, err
	}
	return pluginChanged || patchChanged, nil
}

func UninstallDsh(patchPath string) error {
	pluginPath := dshPluginPath(patchPath)
	_, existsPlugin, err := readDshPluginFile(pluginPath)
	if err != nil {
		return err
	}
	if existsPlugin {
		data, _, err := readDshPluginFile(pluginPath)
		if err != nil {
			return err
		}
		if !containsMarker(string(data)) {
			return fmt.Errorf("hooks: %s is not Aperture-managed, refusing to remove", pluginPath)
		}
	}
	doc, exists, err := readDshPatch(patchPath)
	if err != nil {
		return err
	}
	if !exists {
		if existsPlugin {
			if err := os.Remove(pluginPath); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
		return nil
	}
	if _, err := stripManagedDshPatch(doc, pluginPath); err != nil {
		return err
	}
	data, err := encodeDshPatch(doc)
	if err != nil {
		return err
	}
	if _, err := writeRawOpt(patchPath, data, false); err != nil {
		return err
	}
	if existsPlugin {
		if err := os.Remove(pluginPath); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func dshStatus(patchPath string) (bool, []string, error) {
	info, err := os.Lstat(patchPath)
	if os.IsNotExist(err) {
		return false, []string{"config file does not exist"}, nil
	}
	if err != nil {
		return false, []string{err.Error()}, nil
	}
	if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return false, []string{fmt.Sprintf("existing %s is not a regular file; refusing to touch", patchPath)}, nil
	}
	doc, exists, err := readDshPatch(patchPath)
	if err != nil {
		return false, []string{err.Error()}, nil
	}
	if !exists {
		return false, []string{"config file does not exist"}, nil
	}
	root, rootErr := dshPatchRoot(doc)
	patchInstalled := false
	var warnings []string
	if rootErr != nil {
		warnings = append(warnings, rootErr.Error())
	} else if root != nil {
		for _, entry := range root.Content {
			if id := dshScalarValue(entry, "id"); id == dshPluginID {
				warnings = append(warnings, "foreign aperture-policy row present in DeepSeek Harness patch")
			}
			insert, ok := dshMapValue(entry, "insert")
			if !ok || insert.Kind != yaml.SequenceNode {
				continue
			}
			for _, item := range insert.Content {
				id := dshScalarValue(item, "id")
				name := dshScalarValue(item, "name")
				idMatch := id == dshPluginID
				nameMatch := dshNameMatches(name, dshPluginPath(patchPath))
				if idMatch && nameMatch {
					patchInstalled = true
				} else if idMatch || nameMatch {
					warnings = append(warnings, "conflicting aperture-policy entry present in DeepSeek Harness patch")
				}
			}
		}
	}
	pluginInstalled := false
	pluginPath := dshPluginPath(patchPath)
	pluginData, existsPlugin, pluginErr := readDshPluginFile(pluginPath)
	if pluginErr != nil {
		warnings = append(warnings, pluginErr.Error())
	} else if !existsPlugin {
		warnings = append(warnings, "hook plugin file does not exist")
	} else if !containsMarker(string(pluginData)) {
		warnings = append(warnings, "foreign hook plugin file present; refusing to touch")
	} else {
		pluginInstalled = true
	}
	if patchInstalled && pluginInstalled && len(warnings) == 0 {
		return true, nil, nil
	}
	if patchInstalled != pluginInstalled || len(warnings) > 0 {
		warnings = append([]string{"DeepSeek Harness hooks are partially installed"}, warnings...)
	}
	return false, warnings, nil
}
