// SPDX-License-Identifier: BSD-2-Clause
// The beetlebug site kit script. It has two jobs.
//
// 1. The color theme: Auto, Light, or Dark. A short script in the head of
//    each page (bb-head.html) reads the choice from localStorage and sets
//    data-theme on <html> before the first paint. Auto removes the
//    attribute, so the media query of the system scheme applies. This
//    script fills the .bb-theme button, cycles the three values, and saves
//    the choice. All beetlebug sites use the same key.
// 2. The project switcher: it closes an open details.bb-switch on a click
//    outside it and on Escape.
//
// A <picture> chooses its dark source with a media query on the system
// scheme. With a forced theme, this script sets the media of each such
// source to "all" or "not all", and puts the first value back for Auto.
// The script sends the event "themechange" on document when the theme
// changes. The event bubbles to window.
const KEY = "beetlebug-theme";
const root = document.documentElement;
const NEXT = { auto: "light", light: "dark", dark: "auto" };
const NAME = { auto: "Auto", light: "Light", dark: "Dark" };
// The icon of each value: a half circle, an empty circle, a full circle.
const ICON = { auto: "\u25D0", light: "\u25CB", dark: "\u25CF" };
const current = () => root.dataset.theme || "auto";

function sources(list) {
  const theme = root.dataset.theme;
  for (const s of list) {
    if (s.dataset.media == null) s.dataset.media = s.media;
    const first = s.dataset.media;
    if (!theme) s.media = first;
    else s.media = /prefers-color-scheme:\s*dark/.test(first) === (theme === "dark") ? "all" : "not all";
  }
}
// A source keeps its first media in data-media.
const selector = 'source[media*="prefers-color-scheme"], source[data-media]';
const allSources = () => sources(document.querySelectorAll(selector));

let button = null;
function label() {
  if (!button) return;
  const t = current();
  button.innerHTML = `<span class="tt-icon" aria-hidden="true">${ICON[t]}</span><span class="tt-text">${NAME[t]}</span>`;
  button.setAttribute("aria-label", `Color theme: ${NAME[t]}. Change to ${NAME[NEXT[t]]}`);
  button.title = `Color theme: ${NAME[t]}`;
}

function set(theme) {
  if (theme === "auto") delete root.dataset.theme;
  else root.dataset.theme = theme;
  try {
    if (theme === "auto") localStorage.removeItem(KEY);
    else localStorage.setItem(KEY, theme);
  } catch { /* no storage: the choice applies to this page only */ }
  allSources();
  label();
  document.dispatchEvent(new CustomEvent("themechange", { detail: theme, bubbles: true }));
}

function start() {
  allSources();
  new MutationObserver((records) => {
    for (const r of records) for (const n of r.addedNodes) {
      if (n.nodeType !== 1) continue;
      if (n.matches(selector)) sources([n]);
      else sources(n.querySelectorAll(selector));
    }
  }).observe(document.body, { childList: true, subtree: true });
  button = document.querySelector(".bb-theme");
  if (!button) return;
  button.addEventListener("click", () => set(NEXT[current()]));
  label();
}

if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start, { once: true });
else start();

const menu = () => document.querySelector("details.bb-switch[open]");
document.addEventListener("click", (e) => {
  const d = menu();
  if (d && !d.contains(e.target)) d.removeAttribute("open");
});
document.addEventListener("keydown", (e) => {
  const d = menu();
  if (e.key !== "Escape" || !d) return;
  d.removeAttribute("open");
  d.querySelector("summary").focus();
});
