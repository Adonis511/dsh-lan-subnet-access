/**
 * Browser half of the LAN subnet access plugin.
 *
 * Adds an "Allowed subnets" section after the built-in Remote connection
 * settings. The section edits the Host row's volatile `allow` field through
 * the shared settings form service, so a save is validated against the row's
 * Config schema and reaches the running relay without restarting the plugin.
 */
window.__ModuleLoader__.load({
  id: 'dsh-lan-subnet-access',
  factory(require) {
    const React = require('react')
    const h = React.createElement

    // Must accept exactly what the Host's parseCidr accepts: dotted-quad IPv4
    // with no leading zeros, and an optional prefix from 1 to 32.
    const CIDR_PATTERN = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\/(?:[1-9]|1\d|2\d|3[0-2]))?$/

    const en = {
      title: 'Allowed subnets',
      description: 'Choose which source networks may reach the Web GUI. The plugin listens on this machine’s non-loopback IPv4 addresses automatically, so no listen address or trusted host needs to be configured. Enter one IPv4 address or CIDR range per line, for example 192.168.0.0/16. An empty list exposes nothing.',
      label: 'Source ranges',
      placeholder: '192.168.0.0/16\n10.0.8.0/24',
      hint: 'IPv4 only. Prefix 0 is refused. Changes apply immediately; connections from removed ranges are closed. The advertised Remote connection address follows the current LAN addresses.',
      save: 'Save',
      saving: 'Saving…',
      saved: 'Saved. Changes apply immediately.',
      saveFailed: 'Could not save. The values may have changed in another session; review the latest value and try again.',
      reload: 'Reload',
      conflict: 'The saved ranges changed while you were editing. Reload to get the latest value, or save to replace it.',
      invalid: 'Not an IPv4 address or CIDR range with prefix 1-32: {entries}',
      loading: 'Loading allowed subnets…',
      unavailable: 'This plugin is not running, so its allowed subnets cannot be read or changed here.',
      readOnly: 'This deployment stores settings read-only.',
      unsaved: 'Unsaved changes',
      empty: 'No ranges saved; nothing is exposed.',
      count: 'Saved ranges: {count}',
    }

    const zh = {
      title: '允许的子网',
      description: '选择哪些来源网段可以访问 Web GUI。插件会自动监听本机所有非回环 IPv4 地址，无需另外配置监听地址或可信主机。每行填写一个 IPv4 地址或 CIDR 网段，例如 192.168.0.0/16。列表为空时不会开放任何中继。',
      label: '来源网段',
      placeholder: '192.168.0.0/16\n10.0.8.0/24',
      hint: '仅支持 IPv4，不接受前缀 0。保存后立即生效；被移除网段的现有连接会断开。远程连接页面显示的访问地址会随当前局域网地址自动更新。',
      save: '保存',
      saving: '保存中…',
      saved: '已保存，更改立即生效。',
      saveFailed: '保存失败，值可能已在其他会话中变化；请查看最新值后重试。',
      reload: '重新加载',
      conflict: '在您编辑期间，已保存的网段发生了变化。重新加载可获取最新值，保存则会覆盖它。',
      invalid: '不是 IPv4 地址或前缀为 1-32 的 CIDR 网段：{entries}',
      loading: '正在加载允许的子网…',
      unavailable: '此插件当前未运行，无法在这里读取或修改允许的子网。',
      readOnly: '此部署的设置为只读，无法保存。',
      unsaved: '有未保存的更改',
      empty: '尚未保存任何网段，不开放中继。',
      count: '已保存网段数：{count}',
    }

    const STYLE = `
.lan-subnet-access {
  display: flex;
  flex-direction: column;
  gap: 12px;
  width: 100%;
  max-width: 720px;
  min-width: 0;
  color: var(--dsw-alias-label-primary);
  container-type: inline-size;
}
.lan-subnet-access-title {
  margin: 0;
  font-size: 14px;
  line-height: 22px;
  font-weight: 500;
}
.lan-subnet-access-card {
  display: flex;
  flex-direction: column;
  gap: 12px;
  min-width: 0;
  box-sizing: border-box;
  padding: 16px;
  border: 0.5px solid var(--dsw-alias-settings-card-stroke);
  border-radius: var(--dsw-radius-xl);
  background: var(--dsw-alias-settings-card-fill);
}
.lan-subnet-access-description {
  margin: 0;
  font-size: 13px;
  line-height: 20px;
  color: var(--dsw-alias-label-secondary);
  overflow-wrap: anywhere;
}
.lan-subnet-access-field {
  display: flex;
  flex-direction: column;
  gap: 6px;
  min-width: 0;
}
.lan-subnet-access-label {
  font-size: 13px;
  line-height: 20px;
  font-weight: 500;
}
.lan-subnet-access-textarea {
  display: block;
  box-sizing: border-box;
  width: 100%;
  min-height: 96px;
  resize: vertical;
  padding: 6px 12px;
  border: 0.5px solid var(--dsw-alias-border-l4);
  border-radius: var(--dsw-radius-md);
  background: var(--dsw-alias-bg-layer-3);
  color: var(--dsw-alias-label-primary);
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 13px;
  line-height: 20px;
}
.lan-subnet-access-textarea[aria-invalid='true'] {
  border-color: var(--dsw-alias-state-error-primary);
}
.lan-subnet-access-textarea::placeholder {
  color: var(--dsw-alias-label-tertiary);
}
.lan-subnet-access-textarea:focus-visible {
  outline: 2px solid var(--dsw-alias-brand-primary);
  outline-offset: 1px;
}
.lan-subnet-access-textarea:disabled {
  cursor: not-allowed;
  opacity: 0.6;
}
.lan-subnet-access-hint {
  margin: 0;
  font-size: 12px;
  line-height: 18px;
  color: var(--dsw-alias-label-tertiary);
  overflow-wrap: anywhere;
}
.lan-subnet-access-error {
  margin: 0;
  padding: 8px 10px;
  border-radius: var(--dsw-radius-md);
  font-size: 13px;
  line-height: 20px;
  color: var(--dsw-alias-state-error-primary);
  background: color-mix(in srgb, var(--dsw-alias-state-error-primary) 10%, transparent);
  overflow-wrap: anywhere;
}
.lan-subnet-access-success {
  margin: 0;
  padding: 8px 10px;
  border-radius: var(--dsw-radius-md);
  font-size: 13px;
  line-height: 20px;
  color: color-mix(in srgb, var(--dsw-alias-state-success-primary) 48%, var(--dsw-alias-label-primary));
  background: var(--dsw-alias-state-success-tertiary);
  overflow-wrap: anywhere;
}
.lan-subnet-access-warning {
  margin: 0;
  padding: 8px 10px;
  border: 0.5px solid color-mix(in srgb, var(--dsw-alias-state-warn-primary) 40%, transparent);
  border-radius: var(--dsw-radius-md);
  font-size: 13px;
  line-height: 20px;
  color: var(--dsw-alias-label-primary);
  background: var(--dsw-alias-state-warn-tertiary);
  overflow-wrap: anywhere;
}
.lan-subnet-access-actions {
  display: flex;
  align-items: center;
  justify-content: flex-end;
  flex-wrap: wrap;
  gap: 8px;
}
.lan-subnet-access-status {
  margin-inline-end: auto;
  font-size: 12px;
  line-height: 18px;
  color: var(--dsw-alias-label-tertiary);
}
.lan-subnet-access-button {
  box-sizing: border-box;
  height: 28px;
  padding: 0 10px;
  border: none;
  border-radius: var(--dsw-radius-sm);
  background: var(--dsw-alias-button-primary-fill);
  color: var(--dsw-alias-label-primary-foreground);
  font-size: 12px;
  line-height: 18px;
  cursor: pointer;
}
.lan-subnet-access-button:focus-visible {
  outline: 2px solid var(--dsw-alias-brand-primary);
  outline-offset: 2px;
}
.lan-subnet-access-button:disabled {
  cursor: not-allowed;
  opacity: 0.4;
}
.lan-subnet-access-button-secondary {
  box-sizing: border-box;
  height: 28px;
  padding: 0 10px;
  border: 0.5px solid var(--dsw-alias-border-l3);
  border-radius: var(--dsw-radius-sm);
  background: transparent;
  color: var(--dsw-alias-label-primary);
  font-size: 12px;
  line-height: 18px;
  cursor: pointer;
}
.lan-subnet-access-button-secondary:focus-visible {
  outline: 2px solid var(--dsw-alias-brand-primary);
  outline-offset: 2px;
}
.lan-subnet-access-button-secondary:disabled {
  cursor: not-allowed;
  opacity: 0.4;
}
@media (hover: hover) {
  .lan-subnet-access-button:hover:not(:disabled) {
    background: var(--dsw-alias-button-primary-hover);
  }
  .lan-subnet-access-button-secondary:hover:not(:disabled) {
    background: var(--dsw-alias-interactive-bg-hover);
  }
}
@media (pointer: coarse) {
  .lan-subnet-access-button,
  .lan-subnet-access-button-secondary {
    position: relative;
  }
  .lan-subnet-access-button::after,
  .lan-subnet-access-button-secondary::after {
    content: '';
    position: absolute;
    inset: -8px 0;
  }
}
@container (max-width: 480px) {
  .lan-subnet-access-actions {
    flex-direction: column;
    align-items: stretch;
  }
  .lan-subnet-access-button,
  .lan-subnet-access-button-secondary {
    width: 100%;
  }
}
`

    function parseRanges(text) {
      return text.split(/\r?\n/).map((line) => line.trim()).filter((line) => line !== '')
    }

    /**
     * Edit the Host row's `allow` list.
     * @param {object} props - `t` from the locale seat and the shared settings form supplied by the slot registration.
     */
    function AllowedSubnetsSection({ form, t }) {
      const snapshot = React.useSyncExternalStore(
        React.useCallback((listener) => form.subscribe(listener), [form]),
        () => form.getSnapshot(),
      )
      const ready = snapshot.status === 'ready'
      const saved = ready && snapshot.value !== null && typeof snapshot.value === 'object' && Array.isArray(snapshot.value.allow)
        ? snapshot.value.allow.map(String)
        : []
      const savedText = saved.join('\n')
      const [draft, setDraft] = React.useState(savedText)
      const baseline = React.useRef({ text: savedText, revision: snapshot.revision })
      const [saving, setSaving] = React.useState(false)
      const [notice, setNotice] = React.useState(null)
      const headingId = React.useId()
      const textId = React.useId()
      const hintId = React.useId()
      const errorId = React.useId()
      const statusId = React.useId()

      React.useLayoutEffect(() => {
        // Adopt a Host-side change only while the draft still matches the
        // baseline; a dirty draft keeps its own text and its write fence so an
        // external change becomes visible instead of being overwritten.
        if (draft === savedText) {
          baseline.current = { text: savedText, revision: snapshot.revision }
          return
        }
        if (draft === baseline.current.text) {
          baseline.current = { text: savedText, revision: snapshot.revision }
          setDraft(savedText)
          return
        }
        if (savedText === baseline.current.text && baseline.current.revision !== snapshot.revision) {
          baseline.current = { text: savedText, revision: snapshot.revision }
        }
      }, [savedText, snapshot.revision, draft])

      const ranges = parseRanges(draft)
      const invalid = ranges.filter((range) => !CIDR_PATTERN.test(range))
      const dirty = ranges.join('\n') !== savedText
      const conflict = ready && dirty && savedText !== baseline.current.text
      const writable = ready && snapshot.writable
      const canSave = writable && !saving && dirty && invalid.length === 0
      const visibleNotice = notice !== null && (notice.kind !== 'success' || notice.revision === snapshot.revision)
        ? notice
        : null

      const onChange = (event) => {
        setDraft(event.target.value)
        setNotice(null)
      }
      const reload = () => {
        setDraft(savedText)
        baseline.current = { text: savedText, revision: snapshot.revision }
        setNotice(null)
      }
      const onSubmit = async (event) => {
        event.preventDefault()
        if (!canSave) return
        setSaving(true)
        setNotice(null)
        try {
          // Without a conflict, fence the write at the revision the draft
          // started from. After a conflict the warning above names the
          // overwrite, so the write uses the revision currently displayed.
          const expectedRevision = conflict ? snapshot.revision : baseline.current.revision
          const accepted = await form.mutate([{ op: 'set', path: ['allow'], value: ranges }], expectedRevision)
          setNotice(accepted
            ? { kind: 'success', text: t('saved'), revision: form.getSnapshot().revision }
            : { kind: 'error', text: t('saveFailed') })
        } catch (_error) {
          setNotice({ kind: 'error', text: t('saveFailed') })
        } finally {
          setSaving(false)
        }
      }

      let body
      if (snapshot.status === 'loading') {
        body = h('p', { className: 'lan-subnet-access-description', role: 'status' }, t('loading'))
      } else if (snapshot.status === 'unavailable') {
        body = h('p', { className: 'lan-subnet-access-description', role: 'status' }, t('unavailable'))
      } else {
        const status = !writable
          ? t('readOnly')
          : dirty
            ? t('unsaved')
            : saved.length === 0
              ? t('empty')
              : t('count', { count: String(saved.length) })
        body = h(React.Fragment, null,
          h('p', { className: 'lan-subnet-access-description' }, t('description')),
          conflict && h('p', { className: 'lan-subnet-access-warning', role: 'status' }, t('conflict')),
          h('form', { className: 'lan-subnet-access-field', onSubmit, noValidate: true },
            h('label', { className: 'lan-subnet-access-label', htmlFor: textId }, t('label')),
            h('textarea', {
              id: textId,
              className: 'lan-subnet-access-textarea',
              value: draft,
              placeholder: t('placeholder'),
              rows: 4,
              spellCheck: false,
              autoCapitalize: 'off',
              autoCorrect: 'off',
              disabled: !writable || saving,
              'aria-invalid': invalid.length > 0 || undefined,
              'aria-describedby': invalid.length > 0 ? `${hintId} ${statusId} ${errorId}` : `${hintId} ${statusId}`,
              onChange,
            }),
            h('p', { id: hintId, className: 'lan-subnet-access-hint' }, t('hint')),
            invalid.length > 0 && h('p', { id: errorId, className: 'lan-subnet-access-error', role: 'alert' }, t('invalid', { entries: invalid.join(', ') })),
            visibleNotice !== null && invalid.length === 0 && h('p', {
              className: visibleNotice.kind === 'success' ? 'lan-subnet-access-success' : 'lan-subnet-access-error',
              role: visibleNotice.kind === 'success' ? 'status' : 'alert',
            }, visibleNotice.text),
            h('div', { className: 'lan-subnet-access-actions' },
              h('span', { id: statusId, className: 'lan-subnet-access-status' }, status),
              conflict && h('button', {
                type: 'button',
                className: 'lan-subnet-access-button-secondary',
                disabled: saving,
                onClick: reload,
              }, t('reload')),
              h('button', {
                type: 'submit',
                className: 'lan-subnet-access-button',
                disabled: !canSave,
                'aria-busy': saving || undefined,
              }, saving ? t('saving') : t('save')),
            ),
          ),
        )
      }

      return h('section', { className: 'lan-subnet-access', 'aria-labelledby': headingId },
        h('style', null, STYLE),
        h('h3', { id: headingId, className: 'lan-subnet-access-title' }, t('title')),
        h('div', {
          className: 'lan-subnet-access-card',
          'aria-busy': snapshot.status === 'loading' || undefined,
        }, body),
      )
    }

    return {
      inject: ['slots', 'locale', 'configForms'],
      apply(ctx) {
        const form = ctx.configForms.get('lan-subnet-access')
        ctx.effect(
          () => ctx.locale.register('lanSubnetAccess', { en, zh }),
          'lan-subnet-access: dictionaries',
        )
        ctx.slots.inject('settings.remoteConnection.extensions', () => ctx.slots.register({
          name: 'settings.remoteConnection.extensions',
          id: 'lan-subnet-access.allow',
          order: 10,
          locale: 'lanSubnetAccess',
          inject: () => ({ form }),
        }, AllowedSubnetsSection))
      },
    }
  },
})
