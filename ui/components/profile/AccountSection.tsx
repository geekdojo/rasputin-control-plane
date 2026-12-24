'use client';

// YOUR ACCOUNT (geekdojo/geekdojo-brain#319, ui.md §3.1): the sign-in name,
// which never changes; the display name with EDIT NAME; the email, shown and
// never changed here; and the Rasputin role and app access from me.

import { useState } from 'react';
import { Btn, FG, Input, SectionLabel } from '../kit';
import { MONO } from '../ui-theme';
import { ChangeOutcome } from '../accounts/ChangeOutcome';
import { useAccountChange } from '../accounts/useAccountChange';
import { appsWord, listWords } from '../accounts/state';
import { roleNamesOf } from '../../lib/access';
import type { CurrentUser } from '../../lib/auth';
import type { ProfileAccount, ProfileClient } from '../../lib/profile';
import { CHANGE_SENT, EMAIL_NOTE } from './copy';
import { Fact } from '../accounts/PersonDrawer';
import { noFollow } from './parts';

export function AccountSection({
  me,
  account,
  client,
  go,
  canEdit,
}: {
  me: Pick<CurrentUser, 'roleNames' | 'appAccess'>;
  account: ProfileAccount | null;
  client: Pick<ProfileClient, 'setDisplayName'>;
  go: (next: string) => void;
  /** False while the pre-update prompt stands in for the sign-in methods. */
  canEdit: boolean;
}) {
  const change = useAccountChange({ follow: noFollow, go });
  const [editing, setEditing] = useState(false);
  const [name, setName] = useState('');

  const save = async () => {
    await change.run(() => client.setDisplayName(name));
    setEditing(false);
  };

  return (
    <section style={{ marginBottom: 24 }}>
      <SectionLabel id="your-account">YOUR ACCOUNT</SectionLabel>
      <Fact label="SIGN-IN NAME">{account?.name ?? '-'}</Fact>
      <Fact label="NAME">
        {editing ? (
          <span style={{ display: 'inline-flex', gap: 8 }}>
            <Input aria-label="Your name" value={name} onChange={(e) => setName(e.target.value)} />
            <Btn small disabled={change.busy} onClick={save}>
              SAVE
            </Btn>
            <Btn small variant="ghost" onClick={() => setEditing(false)}>
              CANCEL
            </Btn>
          </span>
        ) : (
          <span style={{ display: 'inline-flex', gap: 12, alignItems: 'center' }}>
            <span>{account?.displayName || '-'}</span>
            {canEdit && account && (
              <Btn
                small
                onClick={() => {
                  setName(account.displayName);
                  setEditing(true);
                }}
              >
                EDIT NAME
              </Btn>
            )}
          </span>
        )}
      </Fact>
      <Fact label="EMAIL">
        <span data-email>{account?.email || '-'}</span>
        <span style={{ marginLeft: 12, color: FG, fontFamily: MONO }}>{EMAIL_NOTE}</span>
      </Fact>
      <Fact label="RASPUTIN ROLE">{listWords((roleNamesOf(me.roleNames) ?? []).map((r) => r.name)) || 'NONE'}</Fact>
      <Fact label="APPS & DEVICES">{me.appAccess ? appsWord(me.appAccess) : '-'}</Fact>
      <ChangeOutcome change={change} sent={CHANGE_SENT} />
    </section>
  );
}
