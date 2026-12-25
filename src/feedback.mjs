// Feedback on a detection rule: two links that open a new GitHub issue in visi-detections, filled in
// for the visitor to finish. No open comments: an issue has an author, a history and somebody to answer it.
// No labels in the link: GitHub answers 404 when the visitor may not set them.

import { html } from './html.mjs';
import { ISSUES, MAIN } from './layout.mjs';

const WARNING = 'This issue is public. Leave out hostnames, user names, internal addresses and anything else about your network.';
const issue = (title, lines) => `${ISSUES}/new?${new URLSearchParams({ title, body: lines.join('\n') })}`;
const about = (slug) => [`Rule: ${slug}`, `Page: ${MAIN}/research/detections/${slug}/`];

export const falsePositiveUrl = (slug) =>
  issue(`False positive: ${slug}`, [
    WARNING, '', ...about(slug), '',
    'What set it off (the program, command line or setting):', '',
    'Why it is harmless:', '',
    'Which version you run (Sigma, Splunk or SentinelOne) and since when:', '',
  ]);

export const workedUrl = (slug) =>
  issue(`Worked for me: ${slug}`, [
    WARNING, '', ...about(slug), '',
    'Which version you run (Sigma, Splunk or SentinelOne) and on what logs:', '',
    'What it caught, or how long it has run without a false alarm:', '',
    'Anything you had to change:', '',
  ]);

/** The two buttons; `compact` for a table cell, where the rule's name is only read out. */
export function feedbackLinks(slug, { compact = false } = {}) {
  const of = compact ? html`<span class="visually-hidden"> of ${slug}</span>` : '';

  return html`<span class="feedback"><a class="btn btn-small" href="${falsePositiveUrl(slug)}">Report a false positive${of}</a><a class="btn btn-small" href="${workedUrl(slug)}">This worked for me${of}</a></span>`;
}

export const FEEDBACK_NOTE = 'Both open a new issue on GitHub for you to finish and send. Issues are public, so leave out hostnames, user names and internal addresses.';
