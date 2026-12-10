// IMAP Migration Hub - progressive enhancement only; every page works without JavaScript.
"use strict";

function localizeTimes(root) {
  root.querySelectorAll("time[datetime]").forEach(function (el) {
    var value = el.getAttribute("datetime");
    if (!value) { return; }
    var d = new Date(value);
    if (!isNaN(d.getTime())) { el.textContent = d.toLocaleString(); }
  });
}

function setText(el, text) { if (el) { el.textContent = text == null ? "" : String(text); } }

function renderProgress(cell, job, kind) {
  if (!cell) { return; }
  cell.textContent = "";
  if (job.percent !== null && job.percent !== undefined) {
    var bar = document.createElement("progress");
    bar.max = 100;
    bar.value = job.percent;
    cell.appendChild(bar);
    cell.appendChild(document.createTextNode(" " + job.percent + "%"));
    cell.appendChild(document.createElement("br"));
  }
  var info = document.createElement("span");
  info.className = "muted";
  if (kind === "clean") {
    info.textContent = job.done + (job.total ? "/" + job.total : "") + " messages · " + job.attachments + " attachments · " + job.bytes;
  } else {
    info.textContent = job.done + " copied · " + job.skipped + " already there · " + job.bytes;
  }
  cell.appendChild(info);
}

function updateBadge(el, job) {
  if (!el) { return; }
  el.className = "badge " + job.status;
  el.textContent = job.status_label;
}

function detailText(job) {
  var text = job.error || job.note || "";
  if (job.next_run) { text += " (next attempt " + new Date(job.next_run).toLocaleTimeString() + ")"; }
  return text;
}

function pollBatch(table) {
  var url = table.getAttribute("data-poll");
  function tick() {
    fetch(url, { credentials: "same-origin", headers: { "Accept": "application/json" } })
      .then(function (r) { if (!r.ok) { throw new Error(r.status); } return r.json(); })
      .then(function (data) {
        data.jobs.forEach(function (job) {
          var row = table.querySelector('tr[data-job="' + job.id + '"]');
          if (!row) { return; }
          updateBadge(row.querySelector('[data-field="status"]'), job);
          setText(row.querySelector('[data-field="mode"]'), job.mode);
          renderProgress(row.querySelector('[data-field="progress"]'), job, data.batch.kind);
          setText(row.querySelector('[data-field="detail"]'), detailText(job));
        });
        setTimeout(tick, data.batch.active ? 3000 : 15000);
      })
      .catch(function () { setTimeout(tick, 15000); });
  }
  setTimeout(tick, 3000);
}

function pollJob(section) {
  var url = section.getAttribute("data-poll");
  var log = document.querySelector('pre[data-field="log"]');
  function tick() {
    fetch(url, { credentials: "same-origin", headers: { "Accept": "application/json" } })
      .then(function (r) { if (!r.ok) { throw new Error(r.status); } return r.json(); })
      .then(function (data) {
        var job = data.job;
        updateBadge(section.querySelector('[data-field="status"]'), job);
        setText(section.querySelector('[data-field="mode"]'), job.mode);
        setText(section.querySelector('[data-field="attempts"]'), job.attempts);
        setText(section.querySelector('[data-field="engine"]'), job.engine || "-");
        setText(section.querySelector('[data-field="detail"]'), detailText(job) || "-");
        renderProgress(section.querySelector('[data-field="progress"]'), job, job.target ? "migrate" : "clean");
        if (log) {
          var atBottom = log.scrollTop + log.clientHeight >= log.scrollHeight - 20;
          setText(log, data.log_tail);
          if (atBottom) { log.scrollTop = log.scrollHeight; }
        }
        var active = ["queued", "running", "retry", "cancelling"].indexOf(job.status) !== -1;
        setTimeout(tick, active ? 2000 : 15000);
      })
      .catch(function () { setTimeout(tick, 15000); });
  }
  setTimeout(tick, 2000);
}

document.addEventListener("DOMContentLoaded", function () {
  localizeTimes(document);
  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      if (!window.confirm(form.getAttribute("data-confirm"))) { event.preventDefault(); }
    });
  });
  var table = document.querySelector("table[data-poll]");
  if (table) { pollBatch(table); }
  var job = document.querySelector("section[data-poll]");
  if (job) { pollJob(job); }
  var log = document.querySelector('pre[data-field="log"]');
  if (log) { log.scrollTop = log.scrollHeight; }
});
