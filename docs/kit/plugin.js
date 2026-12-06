// The header of the beetlebug site kit, on each page of the site.
//
// kit/bb-header.html and kit/bb-head.html are copies of the kit files
// of beetlebug.org, with no change. This plugin fills the placeholders of
// the header and puts it at the start of <body>, outside the React root,
// so React never renders it again and bb.js keeps its theme button.
//
// The theme: the kit keeps the choice (Auto, Light, Dark) in the
// localStorage key "beetlebug-theme" and has no data-theme on <html> for
// Auto. Docusaurus keeps the choice in the key "theme" and always sets
// data-theme to the color in use. The script of sync.js copies the kit
// choice to the key "theme" before the Docusaurus script reads it, and
// removes data-theme for the moments when bb.js reads it. bb.js loads
// with no defer, so its start waits for DOMContentLoaded, between the two
// listeners of sync.js.
import {readFileSync} from 'node:fs';

const here = (f) => readFileSync(new URL(f, import.meta.url), 'utf8');
const esc = (s) => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/"/g, '&quot;');

export default function kitPlugin(context, options) {
  const {baseUrl} = context.siteConfig;
  const {menuUrl, glyph, name, links = [], sibs = []} = options;
  const url = (href) => (/^https?:/.test(href) ? href : baseUrl + href.replace(/^\//, ''));
  const link = (l) => `<a${l.keep ? ' class="bb-keep"' : ''} href="${esc(url(l.href))}">${esc(l.label)}</a>`;
  const sib = (l) => `<a class="bb-sib" href="${esc(url(l.href))}">${esc(l.label)}</a>`;
  const menuLink = `<a href="${menuUrl}">`;
  const template = here('bb-header.html');
  if (!template.includes(menuLink)) throw new Error(`kit: no menu link ${menuUrl}`);
  const header = template
    .replace(menuLink, `<a href="${menuUrl}" aria-current="page">`)
    .replace('{{HERE_URL}}', esc(baseUrl))
    .replace('{{GLYPH}}', esc(glyph))
    .replace('{{HERE_NAME}}', esc(name))
    .replace('{{LINKS}}', links.map(link).join(''))
    .replace('{{SIBS}}', sibs.map(sib).join(''));
  return {
    name: 'beetlebug-kit',
    injectHtmlTags() {
      return {
        headTags: [
          here('bb-head.html').trim(),
          `<script>${here('sync.js').trim()}</script>`,
          `<link rel="stylesheet" href="${baseUrl}kit/bb.css">`,
          `<script src="${baseUrl}kit/bb.js"></script>`,
        ],
        preBodyTags: [header.trim()],
      };
    },
  };
}
