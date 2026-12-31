---
layout: page
title: About me
---

<style>
.about-page { margin-top: 24px; }
.about-page *, .about-page *::before, .about-page *::after { box-sizing: border-box; }
.about-page p { margin: 0; font-size: 16px; line-height: 1.6; }
.about-page .about-intro { font-size: 19px; line-height: 1.6; margin-bottom: 28px; }
.about-page h3 { font-family: 'Open Sans', Helvetica, Arial, sans-serif; font-size: 25px; font-weight: 800; line-height: 1.25; margin: 42px 0 16px; padding-bottom: 9px; border-bottom: 1px solid #eaeaea; color: #333; }
.about-page h4 { font-family: 'Open Sans', Helvetica, Arial, sans-serif; font-size: 15px; font-weight: 700; line-height: 1.4; margin: 0 0 12px; color: #333; }
.about-page ul { list-style: none; margin: 0; padding: 0; }
.about-page li { padding: 0; }
.about-page .about-stats { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 12px; }
.about-page .about-stat { border: 1px solid #e6e6e6; border-top: 3px solid #008AFF; border-radius: 6px; padding: 15px 12px 14px; background: #fff; text-align: center; font-family: 'Open Sans', Helvetica, Arial, sans-serif; }
.about-page .about-value { display: block; font-size: 36px; line-height: 1.1; font-weight: 800; color: #007be0; letter-spacing: -1px; margin-bottom: 8px; }
.about-page .about-label { display: block; font-size: 14px; line-height: 1.35; font-weight: 700; color: #333; }
.about-page .about-sub { display: block; font-size: 12px; line-height: 1.4; color: #666; margin-top: 5px; }
.about-page .about-feature { display: flex; align-items: center; justify-content: center; flex-wrap: wrap; gap: 4px 9px; margin-top: 12px; padding: 10px 14px; background: #f7f7f7; border: 1px solid #eee; border-radius: 6px; font-family: 'Open Sans', Helvetica, Arial, sans-serif; font-size: 14px; line-height: 1.5; text-align: center; }
.about-page .about-podcast { margin-top: 20px; padding: 22px 24px; background: #f3f9ff; border: 1px solid #dcecfb; border-left: 5px solid #008AFF; border-radius: 6px; }
.about-page .about-podcast-head { display: flex; justify-content: space-between; align-items: baseline; gap: 12px; flex-wrap: wrap; margin-bottom: 6px; }
.about-page .about-podcast h3 { margin: 0; padding: 0; border: 0; font-size: 23px; }
.about-page .about-podcast h3 a { color: #222; }
.about-page .about-podcast h3 a:hover { color: #0085A1; }
.about-page .about-kicker { font-family: 'Open Sans', Helvetica, Arial, sans-serif; font-size: 12px; line-height: 1.4; font-weight: 700; text-transform: uppercase; letter-spacing: 1px; color: #006fc7; margin-bottom: 7px; }
.about-page .about-pod-stats { display: grid; grid-template-columns: 1.45fr 1fr; gap: 18px; margin: 18px 0; padding: 16px 0; border-top: 1px solid #dce9f5; border-bottom: 1px solid #dce9f5; }
.about-page .about-pod-stat { font-family: 'Open Sans', Helvetica, Arial, sans-serif; }
.about-page .about-pod-stat + .about-pod-stat { border-left: 1px solid #dce9f5; padding-left: 22px; }
.about-page .about-pod-stat .about-value { margin-bottom: 4px; font-size: 34px; }
.about-page .about-pod-stat .about-label { font-size: 14px; font-weight: 600; }
.about-page .about-related { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px; margin-top: 0; }
.about-page .about-related a { display: block; background: #fff; border: 1px solid #dce9f5; border-radius: 5px; padding: 10px 12px; font-family: 'Open Sans', Helvetica, Arial, sans-serif; font-size: 14px; font-weight: 700; line-height: 1.4; text-decoration: none; }
.about-page .about-related a:hover { border-color: #008AFF; }
.about-page .about-related span { display: block; color: #666; font-size: 12px; font-weight: 400; margin-top: 2px; }
.about-page .about-awards { border: 1px solid #e6e6e6; border-radius: 6px; overflow: hidden; }
.about-page .about-award-group { padding: 16px 20px 17px; }
.about-page .about-award-group + .about-award-group { border-top: 1px solid #eaeaea; }
.about-page .about-award-group--mvh { background: #f8fbfe; }
.about-page .about-award-list { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 10px 24px; }
.about-page .about-award { font-family: 'Open Sans', Helvetica, Arial, sans-serif; font-size: 14px; line-height: 1.4; min-width: 0; }
.about-page .about-award strong { display: block; color: #333; font-weight: 700; }
.about-page .about-award span { display: block; color: #555; margin-top: 1px; }
.about-page .about-award .about-team { font-size: 12px; color: #666; }
.about-page .about-tags { display: flex; flex-wrap: wrap; gap: 7px; margin: 12px 0; padding: 0; }
.about-page .about-tags span, .about-page .about-tags a { display: inline-block; padding: 4px 10px; border: 1px solid #e5e5e5; border-radius: 20px; background: #f8f8f8; font-family: 'Open Sans', Helvetica, Arial, sans-serif; font-size: 13px; line-height: 1.5; color: #404040; text-decoration: none; }
.about-page .about-tags a { color: #007be0; background: #f3f9ff; border-color: #dcecfb; }
.about-page .about-tags a:hover { border-color: #008AFF; text-decoration: underline; }
.about-page .about-muted { color: #666; font-size: 14px; margin-top: 12px; }
.about-page .about-personal { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px; }
.about-page .about-card { border: 1px solid #e6e6e6; border-radius: 6px; padding: 16px 18px; background: #fff; }
.about-page .about-card p { font-size: 15px; line-height: 1.6; }
.about-page .about-card--wide { grid-column: 1 / -1; }
.about-page .about-card h4 { font-size: 16px; margin-bottom: 8px; }
.about-page .about-card .about-tags { margin-bottom: 0; }
.about-page .about-entries li { display: grid; grid-template-columns: 1fr; gap: 2px; padding: 11px 0; border-bottom: 1px solid #eee; font-family: 'Open Sans', Helvetica, Arial, sans-serif; font-size: 14px; line-height: 1.5; }
.about-page .about-entries li:first-child { padding-top: 0; }
.about-page .about-entries li:last-child { border-bottom: 0; padding-bottom: 0; }
.about-page .about-entries strong { color: #333; font-weight: 600; }
.about-page .about-entries > li > span { color: #555; }
.about-page .about-jump { display: flex; flex-wrap: wrap; justify-content: center; gap: 8px 20px; margin: -10px 0 24px; font-family: 'Open Sans', Helvetica, Arial, sans-serif; font-size: 13px; }
@media (max-width: 767px) {
  .about-page { margin-top: 18px; }
  .about-page .about-intro { font-size: 17px; margin-bottom: 22px; }
  .about-page .about-stats { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 9px; }
  .about-page .about-stat { padding: 13px 8px 12px; }
  .about-page .about-value { font-size: 32px; }
  .about-page h3 { font-size: 22px; margin-top: 34px; margin-bottom: 13px; }
  .about-page .about-podcast { padding: 18px 16px; }
  .about-page .about-podcast h3 { font-size: 21px; }
  .about-page .about-pod-stats { grid-template-columns: 1fr 1fr; gap: 12px; }
  .about-page .about-pod-stat + .about-pod-stat { padding-left: 12px; }
  .about-page .about-pod-stat .about-value { font-size: 29px; }
  .about-page .about-related { grid-template-columns: 1fr; gap: 7px; }
  .about-page .about-related a { display: flex; align-items: baseline; justify-content: space-between; gap: 8px; padding: 8px 11px; }
  .about-page .about-related span { margin: 0; text-align: right; }
  .about-page .about-award-group { padding: 14px 15px; }
  .about-page .about-award-list { grid-template-columns: 1fr; gap: 10px; }
  .about-page .about-personal { grid-template-columns: 1fr; }
}
@media (max-width: 365px) {
  .about-page .about-related a { display: block; }
  .about-page .about-related span { text-align: left; }
}
.about-page .about-related a { display: flex; align-items: baseline; justify-content: space-between; gap: 8px; }
.about-page .about-related span { margin-top: 0; text-align: right; }
@media (max-width: 767px) { .about-page .about-related { grid-template-columns: repeat(2, minmax(0, 1fr)); } .about-page .about-related a { display: block; } .about-page .about-related span { text-align: left; margin-top: 2px; } }
.about-page .about-stat { padding: 14px 8px 13px; }
.about-page .about-stat .about-value { font-size: 34px; white-space: nowrap; }
.about-page .about-sub { font-size: 12.5px; color: #555; }
.about-page .about-feature { display: block; }
.about-page .about-podcast-head { align-items: center; flex-wrap: nowrap; }
.about-page .about-listen { flex: none; font-family: "Open Sans", Helvetica, Arial, sans-serif; font-size: 13px; font-weight: 700; background: #007be0; color: #fff; padding: 6px 13px; border-radius: 20px; text-decoration: none; }
.about-page .about-listen:hover { background: #0085A1; color: #fff; }
.about-page .about-pod-stats { margin-bottom: 14px; padding-bottom: 14px; }
.about-page .about-related { grid-template-columns: 1fr 1fr 1.35fr; gap: 10px; }
.about-page .about-related a { display: block; padding: 9px 12px; }
.about-page .about-related span { display: block; text-align: left; margin-top: 2px; }
.about-page .about-award-group { padding: 13px 20px 14px; }
.about-page .about-award-group h4 { margin-bottom: 8px; font-size: 14px; text-transform: uppercase; letter-spacing: .5px; color: #333; }
.about-page .about-award-list { gap: 7px 24px; }
.about-page .about-award { padding-left: 13px; position: relative; font-size: 14px; line-height: 1.45; }
.about-page .about-award::before { content: ""; position: absolute; left: 0; top: .55em; width: 4px; height: 4px; border-radius: 50%; background: #008AFF; }
.about-page .about-award strong, .about-page .about-award span { display: inline; }
.about-page .about-award span { color: #404040; }
.about-page .about-award .about-team { display: block; color: #666; font-size: 12.5px; }
.about-page h3 { margin-top: 34px; margin-bottom: 13px; }
.about-page .about-entries li { display: block; padding: 9px 0; }
.about-page .about-tags { margin-top: 10px; }
@media (min-width: 768px) {
.about-page .about-pair { display: grid; grid-template-columns: 1fr 1fr; border-top: 1px solid #eaeaea; }
.about-page .about-pair .about-award-group { border-top: 0; }
.about-page .about-pair .about-award-group + .about-award-group { border-left: 1px solid #eaeaea; }
.about-page .about-pair .about-award-list { grid-template-columns: 1fr; }
}
@media (max-width: 767px) {
.about-page h3 { margin-top: 30px; }
.about-page .about-stat { padding: 12px 6px; }
.about-page .about-stat .about-value { font-size: 30px; }
.about-page .about-podcast-head { align-items: flex-start; gap: 10px; }
.about-page .about-podcast h3 { font-size: 20px; }
.about-page .about-listen { padding: 5px 10px; margin-top: 1px; }
.about-page .about-pod-stat .about-value { white-space: nowrap; }
.about-page .about-related { grid-template-columns: 1fr 1fr; gap: 7px; }
.about-page .about-related a:last-child { grid-column: 1 / -1; display: flex; justify-content: space-between; align-items: baseline; flex-wrap: wrap; gap: 2px 8px; }
.about-page .about-related a:last-child span { margin-top: 0; }
.about-page .about-award-group { padding: 12px 14px; }
.about-page .about-award-list { gap: 7px; }
}
.about-page .about-entries li { display: grid; grid-template-columns: 1fr; gap: 1px; padding: 8px 0; }
.about-page .about-entries li:first-child { padding-top: 0; }
.about-page .about-entries li:last-child { padding-bottom: 0; }
.about-page .about-kicker { display: flex; align-items: center; justify-content: space-between; margin-bottom: 8px; }
.about-page .about-listen { text-transform: none; letter-spacing: 0; padding: 4px 12px; margin: 0; }
.about-page .about-podcast { position: relative; }
.about-page .about-award { padding-left: 0; }
.about-page .about-award::before { display: none; }
.about-page .about-award .about-place { font-weight: 700; color: #006fc7; }
.about-page .about-award-group--cert .about-award-list { grid-template-columns: 1fr; }
.about-page .about-award-group--mvh .about-team { margin-top: 0; }
@media (min-width: 768px) {
.about-page .about-personal { grid-template-columns: minmax(0, 2fr) minmax(0, 3fr); }
.about-page #hacking .about-tags:not([aria-label]) span { font-size: 12px; padding-left: 8px; padding-right: 8px; }
.about-page #hacking .about-tags:not([aria-label]) { gap: 5px; }
}
.about-page .about-highlights { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-top: 12px; }
.about-page .about-highlight { display: flex; flex-direction: column; justify-content: center; align-items: center; text-align: center; gap: 2px; padding: 10px 12px; background: #f7f7f7; border: 1px solid #eee; border-radius: 6px; font-family: "Open Sans", Helvetica, Arial, sans-serif; font-size: 14px; line-height: 1.4; color: #404040; text-decoration: none; }
.about-page .about-highlight > span { color: #555; font-size: 12.5px; }
.about-page .about-highlight .about-highlight-count { color: #007be0; font-size: 17px; font-weight: 800; }
.about-page a.about-highlight:hover { border-color: #008AFF; }
.about-page .about-st-list { display: flex; flex-wrap: wrap; gap: 7px; }
.about-page .about-st-list li { padding: 4px 10px; border: 1px solid #e5e5e5; border-radius: 20px; background: #f8f8f8; font-family: "Open Sans", Helvetica, Arial, sans-serif; font-size: 13px; line-height: 1.45; color: #404040; }
@media (max-width: 767px) {
.about-page .about-highlights { grid-template-columns: 1fr; gap: 9px; }
.about-page .about-highlight { flex-direction: row; flex-wrap: wrap; gap: 2px 8px; padding: 9px 10px; }
}
.about-page .about-stats { display: flex; flex-wrap: wrap; gap: 12px; }
.about-page .about-stats .about-stat { flex: 1 1 calc(33.333% - 8px); min-width: 0; }
.about-page .about-highlights { grid-template-columns: .8fr 1.1fr 1.35fr; }
.about-page .about-highlight:last-child { flex-direction: row; gap: 9px; text-align: left; }
.about-page .about-elite-logo { flex: none; width: 24px; height: 28px; object-fit: contain; }
.about-page .about-recognition { margin: 20px 0 0; text-align: center; }
.about-page .about-recognition-label { font-family: "Open Sans", Helvetica, Arial, sans-serif; font-size: 12px; line-height: 1.4; font-weight: 600; letter-spacing: .5px; color: #777; margin-bottom: 10px; }
.about-page .about-logos { display: flex; justify-content: center; align-items: center; flex-wrap: wrap; gap: 12px 26px; }
.about-page .about-logos li { display: inline-flex; align-items: center; justify-content: center; gap: 7px; font-family: "Open Sans", Helvetica, Arial, sans-serif; font-size: 15px; line-height: 1; font-weight: 700; color: #858585; transition: color .18s ease; }
.about-page .about-logos img { display: block; width: 24px; height: 24px; object-fit: contain; }
.about-page .about-inline-logo { display: inline-block; width: 14px; height: 14px; object-fit: contain; vertical-align: -2px; margin: 0 2px 0 0; }
.about-page .about-st-list li { display: inline-flex; align-items: center; gap: 3px; }
.about-page .about-logos img, .about-page .about-inline-logo, .about-page .about-elite-logo { filter: grayscale(1); opacity: .65; transition: filter .18s ease, opacity .18s ease; margin-top: 0; margin-bottom: 0; }
.about-page .about-logos li:hover, .about-page .about-logos li:hover { color: #404040; }
.about-page .about-logos li:hover img, .about-page .about-inline-logo:hover, .about-page li:hover .about-inline-logo, .about-page .about-highlight:hover .about-inline-logo, .about-page .about-highlight:hover .about-elite-logo { filter: none; opacity: 1; }
@media (max-width: 767px) {
.about-page .about-stats { gap: 9px; }
.about-page .about-stats .about-stat { flex: 1 1 calc(50% - 5px); }
.about-page .about-stats .about-stat:last-child { flex-basis: 100%; }
.about-page .about-highlights { grid-template-columns: 1fr; }
.about-page .about-highlight:last-child { justify-content: center; text-align: center; }
.about-page .about-logos { gap: 12px 20px; }
.about-page .about-logos li { font-size: 14px; }
}
.about-page .about-award { position: relative; }
.about-page .about-award > .about-inline-logo { position: absolute; left: 0; top: 3px; margin: 0; }
.about-page .about-award-list .about-award { padding-left: 22px; }
.about-page .about-award-group--cert .about-award { padding-left: 0; }
.about-page .about-logos img, .about-page .about-inline-logo, .about-page .about-elite-logo { filter: grayscale(1) brightness(.8); opacity: .85; }
.about-page .about-logos img[src$="amazon.svg"] { filter: grayscale(1) brightness(.55); opacity: .9; }
.about-page .about-logos li:hover img, .about-page .about-logos li:hover img[src$="amazon.svg"], .about-page .about-inline-logo:hover, .about-page li:hover .about-inline-logo, .about-page .about-highlight:hover .about-inline-logo, .about-page .about-highlight:hover .about-elite-logo { filter: none; opacity: 1; }
.about-page .about-recognition-label { color: #666; }
.about-page .about-logos li { color: #707070; }
.about-page .about-logos li:hover { color: #404040; }
@media (max-width: 767px) {
.about-page .about-highlights { grid-template-columns: 1fr; }
.about-page .about-highlight:last-child { flex-direction: row; justify-content: center; text-align: left; gap: 8px; }
.about-page .about-stats .about-stat { padding-left: 4px; padding-right: 4px; }
.about-page .about-stats .about-label { font-size: 13.5px; }
}
@media (max-width: 767px) {
.about-page .about-highlights .about-highlight:last-child { flex-wrap: nowrap; flex-direction: row; }
.about-page .about-highlight:last-child strong { flex: 0 1 auto; }
}
.about-page .about-highlights .about-elite { display: block; text-align: center; align-content: center; }
.about-page .about-elite .about-elite-logo { display: inline-block; width: 18px; height: 22px; vertical-align: middle; margin-right: 4px; }
.about-page .about-highlights .about-elite { display: flex; flex-direction: row; flex-wrap: nowrap; align-items: center; justify-content: center; gap: 7px; text-align: left; }
.about-page .about-elite .about-elite-logo { margin-right: 0; }
.about-page .about-elite strong { text-wrap: balance; }
@media (min-width: 768px) {
.about-page .about-highlights { grid-template-columns: .72fr 1.03fr 1.65fr; }
.about-page .about-highlight { padding-left: 7px; padding-right: 7px; }
}
@media (max-width: 767px) {
.about-page .about-elite strong { text-align: center; }
}
@media (min-width: 768px) {
.about-page .about-highlights { grid-template-columns: .8fr 1.1fr 1.35fr; }
.about-page .about-highlight { padding-left: 12px; padding-right: 12px; }
}
@media (max-width: 767px) {
.about-page .about-highlights .about-elite { gap: 6px; }
.about-page .about-elite strong { text-align: left; flex: 0 1 auto; font-size: 12.5px; text-wrap: nowrap; }
}
@media (max-width: 379px) {
.about-page .about-elite strong { text-wrap: balance; font-size: 13px; }
}
.about-page .about-recognition { margin-top: 22px; padding: 14px 0 15px; border-top: 1px solid #eee; border-bottom: 1px solid #eee; }
.about-page .about-logos { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); gap: 14px 12px; align-items: stretch; }
.about-page .about-logos li { justify-content: flex-start; gap: 7px; min-width: 0; min-height: 30px; font-size: 13px; line-height: 1.25; }
.about-page .about-logos li img { width: 26px; height: 24px; flex: 0 0 26px; object-fit: contain; }
.about-page .about-logos li span { min-width: 0; }
.about-page .about-logos li.about-logo-text { justify-content: center; text-align: center; font-size: 15px; font-weight: 800; letter-spacing: -.2px; }
.about-page .about-logos li.about-logo-text:hover { color: var(--brand-color); }
@media (max-width: 767px) {
 .about-page .about-logos { grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 12px 10px; }
 .about-page .about-logos li { font-size: 13px; min-height: 32px; }
}
.about-page .about-logos { display: flex; flex-wrap: wrap; justify-content: center; align-items: center; gap: 15px 24px; align-content: center; }
.about-page .about-logos li { display: flex; flex: 0 0 auto; align-items: center; justify-content: center; gap: 7px; min-height: 24px; font-size: 14px; line-height: 1.2; white-space: nowrap; text-align: left; }
.about-page .about-logos li img { width: 26px; height: 24px; min-width: 26px; max-width: 26px; flex: 0 0 26px; object-fit: contain; }
.about-page .about-logos li span { flex: 0 0 auto; }
.about-page .about-logos li.about-logo-break { display: block; flex: 0 0 100%; width: 100%; height: 0; min-height: 0; margin: -7.5px 0; padding: 0; }
.about-page .about-logos li.about-logo-text { justify-content: center; font-size: 14px; font-weight: 800; letter-spacing: -.2px; }
.about-page .about-logos li img[src$="govtech.png"] { filter: grayscale(1) brightness(.55); opacity: 1; }
.about-page .about-logos li:hover img[src$="govtech.png"] { filter: none; opacity: 1; }
@media (max-width: 767px) {
 .about-page .about-logos { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 13px 8px; }
 .about-page .about-logos li { justify-content: flex-start; font-size: 12.5px; white-space: normal; min-height: 32px; }
 .about-page .about-logos li span { flex: 0 1 auto; }
 .about-page .about-logos li.about-logo-break { display: none; }
 .about-page .about-logos li.about-logo-text { justify-content: flex-start; text-align: left; padding-left: 33px; font-size: 13.5px; }
}
</style>

<div class="about-page" markdown="0">
<p class="about-intro">My name is <strong>Justin Gardner (Rhynorater)</strong>. I'm a full-time bug bounty hunter in Richmond, Virginia (prev. Yokohama, Japan), co-founder and co-host of the <a href="https://www.criticalthinkingpodcast.io/"><strong>Critical Thinking - Bug Bounty Podcast</strong></a>, and an advisor to <a href="https://caido.io">Caido</a>.</p>
<div class="about-stats" aria-label="Hacking highlights">
<div class="about-stat"><span class="about-value">4×</span><span class="about-label">Most Valuable Hacker</span><span class="about-sub">2 HackerOne · 2 Google</span></div>
<div class="about-stat"><span class="about-value">3</span><span class="about-label">First-place finishes</span><span class="about-sub">Plus five 2nd places</span></div>
<div class="about-stat"><span class="about-value">Top 35</span><span class="about-label">All-time leaderboard</span><span class="about-sub">Google · HackerOne</span></div>
<div class="about-stat"><span class="about-value">2,000+</span><span class="about-label">Vulnerabilities reported</span><span class="about-sub">Across all platforms</span></div>
<div class="about-stat"><span class="about-value">$3M+</span><span class="about-label">In bounties earned</span><span class="about-sub">Across all platforms</span></div>
</div>
<div class="about-highlights">
<a class="about-highlight" href="#show-and-tell"><strong class="about-highlight-count">11× Show &amp; Tell</strong><span>Live Hacking Events</span></a>
<div class="about-highlight"><strong>Most Impactful Report Award</strong><span><img class="about-inline-logo" src="{{ '/img/logos/meta.svg' | relative_url }}" alt="Meta" width="14" height="14"> Meta Prompt2Pwn 2026</span></div>
<div class="about-highlight about-elite"><img class="about-elite-logo" src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="24" height="24"><strong>Recognized as a HackerOne Elite hacker (2022)</strong></div>
</div>
<div class="about-recognition">
<div class="about-recognition-label">Awards and recognition from</div>
<ul class="about-logos">
<li><img src="{{ '/img/logos/google.svg' | relative_url }}" alt="Google" width="24" height="24"><span aria-hidden="true">Google</span></li>
<li><img src="{{ '/img/logos/meta.svg' | relative_url }}" alt="Meta" width="24" height="24"><span aria-hidden="true">Meta</span></li>
<li><img src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="24" height="24"><span aria-hidden="true">HackerOne</span></li>
<li><img src="{{ '/img/logos/amazon.svg' | relative_url }}" alt="Amazon" width="24" height="24"><span aria-hidden="true">Amazon</span></li>
<li><img src="{{ '/img/logos/bugcrowd.svg' | relative_url }}" alt="Bugcrowd" width="24" height="24"><span aria-hidden="true">Bugcrowd</span></li>
<li class="about-logo-break" aria-hidden="true"></li>
<li><img src="{{ '/img/logos/maryland.svg' | relative_url }}" alt="State of Maryland" width="24" height="24"><span aria-hidden="true">State of Maryland</span></li>
<li><img src="{{ '/img/logos/govtech.png' | relative_url }}" alt="GovTech Singapore" width="24" height="24"><span aria-hidden="true">GovTech Singapore</span></li>
<li><img src="{{ '/img/logos/uk-mod.svg' | relative_url }}" alt="UK Ministry of Defence" width="24" height="24"><span aria-hidden="true">UK Ministry of Defence</span></li>
<li class="about-logo-text" style="--brand-color:#4F78B5"><span>Goldman Sachs</span></li>
<li class="about-logo-break" aria-hidden="true"></li>
<li><img src="{{ '/img/logos/shopify.svg' | relative_url }}" alt="Shopify" width="24" height="24"><span aria-hidden="true">Shopify</span></li>
<li><img src="{{ '/img/logos/us-dod.svg' | relative_url }}" alt="US Department of Defense" width="24" height="24"><span aria-hidden="true">US Department of Defense</span></li>
<li><img src="{{ '/img/logos/epicgames.svg' | relative_url }}" alt="Epic Games" width="24" height="24"><span aria-hidden="true">Epic Games</span></li>
<li class="about-logo-text" style="--brand-color:#CC2427"><span>Capital One</span></li>
<li><img src="{{ '/img/logos/salesforce.svg' | relative_url }}" alt="Salesforce" width="24" height="24"><span aria-hidden="true">Salesforce</span></li>
</ul>
</div>
<section class="about-podcast" id="podcast">
<div class="about-kicker">The podcast <a class="about-listen" href="https://www.criticalthinkingpodcast.io/">Listen →</a></div>
<div class="about-podcast-head"><h3><a href="https://www.criticalthinkingpodcast.io/">Critical Thinking - Bug Bounty Podcast</a></h3></div>
<p>CTBB is a weekly technical bug bounty podcast, by hackers for hackers.</p>
<div class="about-pod-stats">
<div class="about-pod-stat"><span class="about-value">10,000s</span><span class="about-label">Weekly hacker listeners</span></div>
<div class="about-pod-stat"><span class="about-value">200+</span><span class="about-label">Episodes since 2023</span></div>
</div>
<div class="about-related">
<a href="https://blog.criticalthinkingpodcast.io/">HackerNotes<span>Newsletter</span></a>
<a href="https://www.criticalthinkingpodcast.io/discord-landing/">Discord<span>Community</span></a>
<a href="https://lab.ctbb.show/">Critical Research Lab<span>Pays hackers for published research</span></a>
</div>
</section>
<section id="awards">
<h3 id="certifications-and-awards">certifications and awards</h3>
<div class="about-awards">
<div class="about-award-group about-award-group--mvh"><h4>Most Valuable Hacker</h4><ul class="about-award-list">
<li class="about-award"><img class="about-inline-logo" src="{{ '/img/logos/google.svg' | relative_url }}" alt="Google" width="14" height="14"> <strong>Google AI bugSWAT Tokyo 2025</strong><span class="about-team">Team award, with rez0, Ciarán (monke), and Lupin</span></li>
<li class="about-award"><img class="about-inline-logo" src="{{ '/img/logos/google.svg' | relative_url }}" alt="Google" width="14" height="14"> <strong>Google bugSWAT Las Vegas 2024</strong><span class="about-team">Team award, with Lupin</span></li>
<li class="about-award"><img class="about-inline-logo" src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="14" height="14"> <strong>H1-3493 Barcelona 2022</strong></li>
<li class="about-award"><img class="about-inline-logo" src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="14" height="14"> <strong>H1-2108 2021</strong></li>
</ul></div>
<div class="about-award-group "><h4>Event wins</h4><ul class="about-award-list">
<li class="about-award"><img class="about-inline-logo" src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="14" height="14"> <strong class="about-place">1st Place</strong> · <span>H1-468 Stockholm 2025</span></li>
<li class="about-award"><img class="about-inline-logo" src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="14" height="14"> <strong class="about-place">1st Place</strong> · <span>H1-407 2023</span></li>
<li class="about-award"><img class="about-inline-logo" src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="14" height="14"> <strong class="about-place">1st Place (Most Reputation)</strong> · <span>H1-415 2019</span></li>
</ul></div>
<div class="about-award-group "><h4>Second- and third-place finishes</h4><ul class="about-award-list">
<li class="about-award"><img class="about-inline-logo" src="{{ '/img/logos/bugcrowd.svg' | relative_url }}" alt="Bugcrowd" width="14" height="14"> <strong class="about-place">2nd Place</strong> · <span>Bugcrowd Bug Bash Maryland 2026</span></li>
<li class="about-award"><img class="about-inline-logo" src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="14" height="14"> <strong class="about-place">2nd Place</strong> · <span>H1-305 2024 (Miami)</span></li>
<li class="about-award"><img class="about-inline-logo" src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="14" height="14"> <strong class="about-place">2nd Place Winner</strong> · <span>H1-303 2022</span></li>
<li class="about-award"><img class="about-inline-logo" src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="14" height="14"> <strong class="about-place">2nd Place Winner</strong> · <span>H1-2108 2021</span></li>
<li class="about-award"><img class="about-inline-logo" src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="14" height="14"> <strong class="about-place">2nd Place Winner</strong> · <span>H1-2102 2021</span></li>
<li class="about-award"><img class="about-inline-logo" src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="14" height="14"> <strong class="about-place">3rd Place</strong> · <span>H1-65 2024</span></li>
</ul></div>
<div class="about-award-group "><h4>Special awards</h4><ul class="about-award-list">
<li class="about-award"><img class="about-inline-logo" src="{{ '/img/logos/meta.svg' | relative_url }}" alt="Meta" width="14" height="14"> <strong>Most Impactful Report Award</strong> — <span>Prompt2Pwn 2026 (Meta)</span></li>
<li class="about-award"><img class="about-inline-logo" src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="14" height="14"> <strong>Exterminator</strong> — <span>H1-361 2026</span><span class="about-team">Most critical vulnerability</span></li>
<li class="about-award"><img class="about-inline-logo" src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="14" height="14"> <strong>Eradicator</strong> — <span>H1-468 Stockholm 2025</span><span class="about-team">Most valid reports</span></li>
<li class="about-award"><img class="about-inline-logo" src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="14" height="14"> <strong>Exterminator</strong> — <span>H1-468 Stockholm 2025</span><span class="about-team">Most critical vulnerability</span></li>
<li class="about-award"><img class="about-inline-logo" src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="14" height="14"> <strong>Exterminator</strong> — <span>H1-407 2023</span><span class="about-team">Most critical vulnerability</span></li>
<li class="about-award"><img class="about-inline-logo" src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="14" height="14"> <strong>HackerOne Elite</strong> — <span>2022</span></li>
<li class="about-award"><img class="about-inline-logo" src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="14" height="14"> <strong>Best Collaborator</strong> — <span>H1-2108 2021</span></li>
<li class="about-award"><img class="about-inline-logo" src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="14" height="14"> <strong>Best Team Collaboration</strong> — <span>H1-2102 2021</span></li>
<li class="about-award"><img class="about-inline-logo" src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="14" height="14"> <strong>Best Team Collaboration</strong> — <span>DISTURBANCE H1-2006 2020</span></li>
</ul></div>
<div class="about-award-group" id="show-and-tell"><h4>Show &amp; Tell (11×)</h4><ul class="about-st-list">
<li><img class="about-inline-logo" src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="14" height="14"> H1-361 2026</li>
<li><img class="about-inline-logo" src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="14" height="14"> H1-468 Stockholm 2025</li>
<li><img class="about-inline-logo" src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="14" height="14"> H1-65 2024</li>
<li><img class="about-inline-logo" src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="14" height="14"> H1-305 2024 (Miami)</li>
<li><img class="about-inline-logo" src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="14" height="14"> H1-4420 2023 (Salesforce)</li>
<li><img class="about-inline-logo" src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="14" height="14"> H1-213 2023</li>
<li><img class="about-inline-logo" src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="14" height="14"> H1-407 2023</li>
<li><img class="about-inline-logo" src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="14" height="14"> H1-3493 Barcelona 2022</li>
<li><img class="about-inline-logo" src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="14" height="14"> H1-2108 2021</li>
<li><img class="about-inline-logo" src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="14" height="14"> H1-604 Vancouver 2019</li>
<li><img class="about-inline-logo" src="{{ '/img/logos/hackerone.svg' | relative_url }}" alt="HackerOne" width="14" height="14"> H1-702 Las Vegas 2018</li>
</ul></div>
<div class="about-award-group about-award-group--cert"><h4>Certification</h4><ul class="about-award-list">
<li class="about-award"><strong>Offensive Security Certified Professional (OSCP)</strong> — <span>June 27th, 2018</span></li>
</ul></div>
</div>
</section>
<section id="hacking">
<h3>hacking</h3>
<p>I've been a full-time bounty hunter since March 2020, competing in nearly every HackerOne Live Hacking Event and deep-diving many private and public HackerOne programs.</p>
<div class="about-tags"><span>Web application hacking</span><span>0-day hunting</span><span>Code review &amp; reverse engineering</span><span>Hardware / IoT</span><span>Security research</span></div>
<p class="about-muted">Previously a Penetration Tester at <a href="https://synercomm.com">SynerComm</a>.</p>
<div class="about-tags" aria-label="Profiles">
<a href="https://hackerone.com/rhynorater">HackerOne</a>
<a href="https://bugcrowd.com/h/rhynorater">Bugcrowd</a>
<a href="https://bughunters.google.com/profile/11d605f1-2301-4026-9c12-35db14165e6e">Google Bug Hunters</a>
<a href="https://x.com/Rhynorater">X</a>
<a href="https://www.linkedin.com/in/rhynorater/">LinkedIn</a>
<a href="https://www.criticalthinkingpodcast.io/">CTBB</a>
</div>
</section>
<section id="personal">
<h3>outside of security</h3>
<div class="about-personal">
<div class="about-card about-card--wide"><h4>Family and hobbies</h4>
<p>I am a foster and adoptive dad to two teenage girls. My hobbies are language learning (Japanese: Fluent-ish, Italian: Rusty Intermediate), Volleyball, Jiu-Jitsu, and spending time with my lovely wife Mariah.</p></div>
<div class="about-card about-card--wide"><h4>Faith</h4>
<p>I am also a Christian and love to talk about Jesus! If you are someone who wants to talk about Jesus or a Christian yourself, please reach out!</p></div>
</div>
</section>
<section id="speaking">
<h3>speaking</h3>
<ul class="about-entries">
<li><strong>Zero Trust World 2026 (ThreatLocker), Orlando</strong><span>Hands-on lab, "Introduction to Web Hacking"</span></li>
<li><strong>NahamCon 2025 keynote</strong><span>"Is It Time To Integrate AI as a Manual Hacker?"</span></li>
<li><strong>DEF CON 33 Bug Bounty Village (2025)</strong><span><a href="https://www.youtube.com/watch?v=_Y0oexpt-R8">"Becoming a Caido Power User"</a></span></li>
<li><strong>GreHack24, Grenoble, France</strong><span>Workshop, "High ROI Hacking Techniques with Caido"</span></li>
<li><strong>DEF CON 32 Bug Bounty Village (2024)</strong><span>Talk, "Top War Stories from a TryHard Bug Bounty Hunter," and workshop, "High ROI Manual Bug Hunting Techniques"</span></li>
</ul>
</section>
<section id="papers">
<h3>papers and publications</h3>
<ul class="about-entries">
<li><span><a href="https://docs.google.com/presentation/d/12uosHPJp2qwu8PXzURkhy8YqMTN-mLp9tJR6PXS9s6A/view"><strong>"Crossing the KASM - a Webapp Pentest Story"</strong></a></span><span>DEFCON 2022 Main Stage - <a href="https://twitter.com/erbbysam">Sam Erb</a>, Justin Gardner (Rhynorater)</span></li>
<li><a href="https://docs.google.com/presentation/d/1He_zFFXCuft3LsZTXbHKoDxQHNoSveZg2c2uF1HKuaw/edit"><strong>"Graphing Out Internal Networks with CVE-2020-13379"</strong></a><span>HacktivityCon 2020</span></li>
<li><a href="https://edoverflow.com/2019/ci-knew-there-would-be-bugs-here/"><strong>"CI Knew There Would Be Bugs Here"</strong></a><span><a href="https://edoverflow.com">EdOverflow</a>, <a href="https://www.corben.io">Corben Leo</a>, Justin Gardner (Rhynorater)</span></li>
</ul>
</section>
</div>
