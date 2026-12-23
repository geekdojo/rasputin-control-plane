'use client';

// /settings/accounts/radius — the RADIUS tab (geekdojo/geekdojo-brain#1047).
// It reads the Accounts layout's shared RADIUS state; while RADIUS is off it
// says so and holds nothing else.

import { RadiusTab } from '../../../../../components/accounts/RadiusTab';

export default function AccountsRadiusPage() {
  return <RadiusTab />;
}
