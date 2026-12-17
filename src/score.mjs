// The VISI score, versioned: how each daily digest picked and scored its
// indicators. The source of truth is src/worker/visi-score.json in
// visiutrgv/visi-dashboard; the Control Center worker scores from it and
// publishes a copy with every digest to dsuyu1/visi as
// jekyll/_data/visi_score.json, which --ti reads. src/visi-score.json here is
// a checked-in copy used only when the main site doesn't have that file yet.
// scoreExplanation() must say what visi-dashboard's visiscore.mjs says (the
// PDF footnote); change both together.

import { readFileSync } from 'node:fs';

export const FALLBACK_SCORE = JSON.parse(readFileSync(new URL('./visi-score.json', import.meta.url), 'utf8'));

/** A usable config, or null. */
export function checkScore(config) {
  if (!config || typeof config !== 'object' || !Array.isArray(config.versions) || !config.versions.length) return null;
  if (!config.versions.every((v) => v && typeof v.version === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(String(v.from)) && v.selection && typeof v.selection === 'object')) return null;
  if (!config.versions.some((v) => v.version === String(config.current))) return null;

  return config;
}

export const currentVersion = (config) => config.versions.find((v) => v.version === String(config.current));

/** The version in force for a digest dated `date` (YYYY-MM-DD). */
export function versionFor(config, date) {
  const d = String(date).slice(0, 10);

  return config.versions.find((v) => d >= v.from && (!v.to || d <= v.to)) ?? (d < config.versions[0].from ? config.versions[0] : currentVersion(config));
}

const ruleText = (r) => (r.points >= 0 ? `adds ${r.points} when ${r.text}` : `takes off ${-r.points} for ${r.text}`);
const and = (xs) => (xs.length < 2 ? xs.join('') : `${xs.slice(0, -1).join(', ')} and ${xs.at(-1)}`);
const sentence = (s) => s.charAt(0).toUpperCase() + s.slice(1);

/** Plain text: the same sentences as visi-dashboard's scoreExplanation(). */
export function scoreExplanation(v) {
  if (!v.scored) return `Before the VISI score, a digest counted ${v.selection.text}.`;
  const t = v.base.threatfox;
  const [lo, hi] = t.confidence.map((c) => Math.round(t.offset + t.per_confidence * c));

  return [
    `It starts at ${v.base.urlhaus} for Abuse.ch URLhaus (which checks each URL served malware), ${lo} to ${hi} for ThreatFox by its own confidence and ${v.base.other} for other feeds; it ${and(v.rules.map(ruleText))}.`,
    ...(v.notes ?? []),
    `A digest counts the indicators scoring ${v.min_score} or more.`,
  ]
    .map(sentence)
    .join(' ');
}

const MONTHS = ['Jan.', 'Feb.', 'March', 'April', 'May', 'June', 'July', 'Aug.', 'Sept.', 'Oct.', 'Nov.', 'Dec.'];

/** "Dec. 12" (AP style, as the digests write dates). */
export const apDay = (d) => `${MONTHS[Number(String(d).slice(5, 7)) - 1]} ${Number(String(d).slice(8, 10))}`;

/** "Dec. 12 to 15", "Dec. 16 on", "up to Dec. 11". */
export function span(v) {
  if (!v.to) return `from the ${apDay(v.from)} digest`;

  return `${apDay(v.from)} to ${apDay(v.to)}`;
}

/** The correction note for a digest's files, or null. */
export const digestNote = (config, date) => (config.digest_notes ?? []).find((n) => date >= n.from && date <= n.to) ?? null;

/** The note for a weekly report, or null. */
export const weeklyNote = (config, date) => (config.weekly_notes ?? []).find((n) => n.date === date) ?? null;

/** Days on which the digest selection changed: [{ day, from, to }]. */
export function selectionChanges(config) {
  const out = [];

  config.versions.forEach((v, i) => {
    const prev = config.versions[i - 1];

    if (prev && prev.selection.id !== v.selection.id) out.push({ day: v.from, from: prev.selection, to: v.selection });
  });

  return out;
}

/** The first day of the current selection method. */
export function currentSelectionSince(config) {
  const cur = currentVersion(config).selection.id;
  let since = currentVersion(config).from;

  for (const v of [...config.versions].reverse()) {
    if (v.selection.id !== cur) break;
    since = v.from;
  }

  return since;
}
