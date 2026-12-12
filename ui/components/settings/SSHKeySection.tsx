'use client';

// SSH KEY FOR NEW NODES on Settings → Node access. One key, forward-only
// (geekdojo/geekdojo-brain#246). The copy has to say both halves plainly: the
// key goes into nodes enrolled from now on, and nothing here reaches a node
// that is already enrolled.

import { useEffect, useState } from 'react';
import { Btn, FG, HAIR, Hint, Input, SectionLabel, Tok } from '../kit';
import { ConfirmModal } from '../ConfirmModal';
import { ACCENT, MONO } from '../ui-theme';
import { errorSentence, getOperatorKey, setOperatorKey, type OperatorKey } from '../../lib/api';
import { ENROLLED_NODE_KEY_PROCEDURE_URL, operatorKeyDraft } from '../../lib/operator-key';
import { SECTION } from './routes';

export function SSHKeySection() {
  const [stored, setStored] = useState<OperatorKey | null>(null);
  const [draft, setDraft] = useState('');
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [confirmClear, setConfirmClear] = useState(false);

  useEffect(() => {
    let alive = true;
    getOperatorKey()
      .then((k) => alive && setStored(k))
      .catch((e) => alive && setErr(errorSentence(e, "Rasputin couldn't read the saved SSH key.")));
    return () => {
      alive = false;
    };
  }, []);

  async function save(key: string) {
    setBusy(true);
    setErr(null);
    try {
      setStored(await setOperatorKey(key));
      setDraft('');
    } catch (e) {
      setErr(errorSentence(e, key ? "The SSH key wasn't saved." : "The SSH key wasn't cleared."));
    } finally {
      setBusy(false);
      setConfirmClear(false);
    }
  }

  const draftState = stored ? operatorKeyDraft(stored, draft) : { key: '', canSave: false };

  return (
    <>
      <SectionLabel id={SECTION.sshKey}>SSH KEY FOR NEW NODES</SectionLabel>
      <Hint style={{ marginBottom: 8 }}>
        The SSH <em>public</em> key the Add-node wizard fills in for you. It is written into the enrollment
        file of each node you add <em>from now on</em>.
      </Hint>
      <Hint style={{ marginBottom: 16 }}>
        It does <em>not</em> change nodes that are already enrolled. Each keeps the key it was enrolled with —
        replacing or clearing the key here does not remove it from any node. Changing the key on an enrolled
        node is a manual step on that node — see{' '}
        <a href={ENROLLED_NODE_KEY_PROCEDURE_URL} target="_blank" rel="noreferrer" style={{ color: ACCENT }}>
          replacing the SSH key on an enrolled node
        </a>
        .
      </Hint>

      {stored === null && !err && <Hint>Loading…</Hint>}
      {err && <Hint warn style={{ marginBottom: 12 }}>{err}</Hint>}

      {stored !== null && (
        <div style={{ maxWidth: 720 }}>
          {stored.key ? (
            <div
              style={{
                display: 'flex',
                alignItems: 'center',
                gap: 10,
                padding: '8px 10px',
                border: `1px solid ${HAIR}`,
                marginBottom: 8,
              }}
            >
              <span
                style={{
                  flex: 1,
                  color: FG,
                  fontSize: 10,
                  fontFamily: MONO,
                  overflow: 'hidden',
                  textOverflow: 'ellipsis',
                  whiteSpace: 'nowrap',
                }}
                title={stored.key}
              >
                {stored.key}
              </span>
              <Btn small variant="ghost" onClick={() => setConfirmClear(true)} disabled={busy}>
                CLEAR
              </Btn>
            </div>
          ) : (
            <Hint style={{ marginBottom: 8 }}>
              No key saved — the wizard won&apos;t fill one in. The next node you add with a key saves that key
              here.
            </Hint>
          )}

          {stored.ignoredKeys > 0 && (
            <Hint warn style={{ marginBottom: 8 }}>
              An earlier version saved {stored.ignoredKeys} more {stored.ignoredKeys === 1 ? 'key' : 'keys'} here.
              Only the key above was ever filled in by the wizard, so {stored.ignoredKeys === 1 ? 'it is' : 'they are'}{' '}
              ignored. Saving or clearing the key removes {stored.ignoredKeys === 1 ? 'it' : 'them'}.
            </Hint>
          )}

          <div style={{ display: 'flex', gap: 8, marginTop: 12 }}>
            <Input
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              placeholder="ssh-ed25519 AAAA… you@laptop"
              aria-label={stored.key ? 'Replacement SSH public key' : 'SSH public key'}
              spellCheck={false}
              style={{ flex: 1 }}
            />
            <Btn variant="primary" small onClick={() => save(draftState.key)} disabled={busy || !draftState.canSave}>
              {busy ? 'SAVING…' : stored.key ? 'REPLACE KEY' : 'SAVE KEY'}
            </Btn>
          </div>
          {draftState.error ? (
            <Hint warn style={{ marginTop: 6 }}>{draftState.error}</Hint>
          ) : (
            <Hint style={{ marginTop: 6 }}>
              Paste a public key line, e.g. from <Tok>~/.ssh/id_ed25519.pub</Tok>.
            </Hint>
          )}
        </div>
      )}

      {confirmClear && (
        <ConfirmModal
          title="Clear the SSH key for new nodes?"
          message={
            'The Add-node wizard will stop filling in a key for new nodes.\n\n' +
            'Nodes already enrolled keep their key — clearing it here does not remove it from any node.'
          }
          confirmLabel={busy ? 'CLEARING…' : 'CLEAR KEY'}
          onConfirm={() => save('')}
          onCancel={() => setConfirmClear(false)}
        />
      )}
    </>
  );
}
