export function getEventAlertLevel(ev) {
  const lvl = String(ev?.alert_level || '').toUpperCase();
  if (lvl === 'HIGH' || lvl === 'MEDIUM' || lvl === 'LOW' || lvl === 'NONE') {
    return lvl;
  }
  const pred = String(ev?.prediction || '').toLowerCase();
  if (pred === 'high' || pred === 'suspicious') return 'HIGH';
  if (pred === 'medium') return 'MEDIUM';
  if (pred === 'low') return 'LOW';
  return 'NONE';
}

export function isEventAttack(ev) {
  return Boolean(ev?.is_attack) || getEventAlertLevel(ev) === 'HIGH';
}

export function isAlertEvent(ev) {
  const lvl = getEventAlertLevel(ev);
  return lvl === 'HIGH' || lvl === 'MEDIUM' || lvl === 'LOW';
}

export function getAlertMeta(ev) {
  const lvl = getEventAlertLevel(ev);
  if (lvl === 'HIGH') {
    return {
      level: 'HIGH',
      label: 'HIGH · ATTACK',
      shortLabel: 'HIGH · ATTACK',
      badgeClass: 'badge-suspicious',
      boxBg: 'var(--danger-soft)',
      boxBorder: '#fecaca',
      isAttack: true,
    };
  }
  if (lvl === 'MEDIUM') {
    return {
      level: 'MEDIUM',
      label: 'MEDIUM ALERT',
      shortLabel: 'MEDIUM',
      badgeClass: 'badge-warn',
      boxBg: 'var(--warn-soft)',
      boxBorder: '#fde68a',
      isAttack: false,
    };
  }
  if (lvl === 'LOW') {
    return {
      level: 'LOW',
      label: 'LOW ALERT',
      shortLabel: 'LOW',
      badgeClass: 'badge-low',
      boxBg: '#eff6ff',
      boxBorder: '#bfdbfe',
      isAttack: false,
    };
  }
  return {
    level: 'NONE',
    label: 'NORMAL',
    shortLabel: 'NORMAL',
    badgeClass: 'badge-normal',
    boxBg: 'var(--success-soft)',
    boxBorder: '#a7f3d0',
    isAttack: false,
  };
}
