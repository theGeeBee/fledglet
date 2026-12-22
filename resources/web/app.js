"use strict";

const element = (id) => document.getElementById(id);
const ui = {
  token: element("token"),
  connectForm: element("connect-form"),
  connect: element("connect"),
  connection: element("connection"),
  recipeHeading: element("recipe-heading"),
  example: element("example"),
  loadExample: element("load-example"),
  file: element("recipe-file"),
  guidedEditor: element("guided-editor"),
  jsonEditor: element("json-editor"),
  recipeForm: element("recipe-form"),
  recipeJson: element("recipe-json"),
  recipe: element("recipe"),
  draftNote: element("draft-note"),
  plan: element("plan-button"),
  exportRecipe: element("export-recipe"),
  attempt: element("attempt"),
  resumeForm: element("resume-form"),
  resume: element("resume-button"),
  review: element("review"),
  reviewHeading: element("review-heading"),
  reviewNote: element("review-note"),
  planSummary: element("plan-summary"),
  planJson: element("plan"),
  privateInputs: element("private-inputs"),
  vmHelp: element("vm-help"),
  fields: element("fields"),
  acme: element("acme"),
  agreement: element("acme-agreement"),
  apply: element("apply-button"),
  activityHeading: element("activity-heading"),
  status: element("status"),
  error: element("error"),
  resultError: element("result-error"),
  progress: element("progress"),
  checkStatus: element("check-status"),
  exportReport: element("export-report"),
  stop: element("stop"),
};

const examples = new Set(["nextcloud-only", "eurooffice", "collabora-harp"]);
let maxRecipeBytes = 64 * 1024;
const statusNames = {
  idle: "Ready to review an installation.",
  running: "Installation in progress.",
  complete: "Installation complete.",
  failed: "Installation failed.",
};

let token = "";
let state = null;
let review = null;
let recipeAvailable = false;
let reviewedDraft = "";
let busy = false;
let stopped = false;
let options = null;
let guided = false;
let pollTimer;

function updateControls() {
  const canReview = token && state === "idle" && !busy;
  const canStop = token && state && state !== "running" && !busy;
  const draftLocked = busy || (state && state !== "idle") || stopped;
  ui.token.disabled = busy || Boolean(token) || stopped;
  ui.connect.disabled = ui.token.disabled;
  ui.example.disabled = draftLocked;
  ui.loadExample.disabled = draftLocked || !examples.has(ui.example.value);
  ui.file.disabled = draftLocked;
  ui.guidedEditor.disabled = draftLocked || !options || guided;
  ui.jsonEditor.disabled = draftLocked || !guided;
  ui.recipeForm.disabled = draftLocked;
  ui.recipe.readOnly = draftLocked;
  ui.attempt.readOnly = draftLocked;
  ui.plan.disabled = !canReview;
  ui.resume.disabled = !canReview;
  ui.apply.disabled = !canReview || !review?.approval;
  ui.exportRecipe.disabled = !canStop || !recipeAvailable || reviewedDraft !== ui.recipe.value;
  ui.checkStatus.disabled = !token || busy;
  ui.exportReport.disabled = !token || busy || state !== "complete";
  ui.stop.disabled = !canStop;
}

function clearReview() {
  for (const { input } of review?.fields ?? []) input.value = "";
  review = null;
  ui.fields.replaceChildren();
  ui.agreement.checked = false;
  ui.planJson.textContent = "";
  ui.review.hidden = true;
}

function invalidateReview(message) {
  clearReview();
  reviewedDraft = null;
  ui.draftNote.textContent = message;
  updateControls();
}

function showJson() {
  guided = false;
  ui.recipeForm.hidden = true;
  ui.recipeForm.replaceChildren(ui.recipeForm.firstElementChild);
  ui.recipeJson.hidden = false;
  ui.guidedEditor.setAttribute("aria-pressed", "false");
  ui.jsonEditor.setAttribute("aria-pressed", "true");
}

function showGuided(source) {
  showRecipeForm(ui.recipeForm, source, options, (draft) => {
    ui.recipe.value = JSON.stringify(draft, null, 2) + "\n";
    invalidateReview("Draft changed. Review it again before applying.");
  }, (error) => {
    showJson();
    ui.error.textContent = error.message;
    ui.error.hidden = false;
    ui.error.focus();
    updateControls();
  });
  guided = true;
  ui.recipeForm.hidden = false;
  ui.recipeJson.hidden = true;
  ui.guidedEditor.setAttribute("aria-pressed", "true");
  ui.jsonEditor.setAttribute("aria-pressed", "false");
}

async function openGuided() {
  if (!options) return;
  if (ui.recipe.value === "") {
    const source = structuredClone(options.new_recipe);
    showGuided(source);
    ui.recipe.value = JSON.stringify(source, null, 2) + "\n";
    invalidateReview("Fill in the site and networks before reviewing.");
  } else {
    showGuided(await request("/api/options", { recipe: recipeText() }));
  }
}

function clearSession() {
  token = "";
  ui.token.value = "";
  state = null;
  ui.connectForm.hidden = false;
  clearReview();
  recipeAvailable = false;
  reviewedDraft = "";
  options = null;
  showJson();
  window.clearTimeout(pollTimer);
}

async function request(path, payload, asText = false) {
  const headers = {};
  if (path.startsWith("/api/")) headers.Authorization = `Bearer ${token}`;
  if (payload !== undefined) headers["Content-Type"] = "application/json";

  let response;
  try {
    response = await fetch(path, {
      method: payload === undefined ? "GET" : "POST",
      headers,
      body: payload === undefined ? undefined : JSON.stringify(payload),
      mode: "same-origin",
      credentials: "omit",
      cache: "no-store",
      redirect: "error",
      // Preserve the browser's Origin on POST under the page's no-referrer policy.
      referrerPolicy: "same-origin",
    });
  } catch {
    throw new Error("Cannot reach the installer. Check the launch terminal and SSH tunnel.");
  }
  if (response.status === 401 || response.status === 410) {
    clearSession();
    ui.connection.textContent = "Not connected.";
    ui.status.textContent = "Waiting for connection.";
    showProgress([], "");
    throw new Error(response.status === 401
      ? "Launch token rejected. Enter the token shown in the launch terminal."
      : "This session expired. Start the installer again in the launch terminal.");
  }
  if (response.status === 204) return null;
  if (response.ok && asText) return response.text();

  let result;
  try {
    result = await response.json();
  } catch {
    throw new Error(`The installer did not return JSON (HTTP ${response.status}).`);
  }
  if (!response.ok) {
    throw new Error(typeof result?.error === "string" ? result.error : `Request failed (HTTP ${response.status}).`);
  }
  return result;
}

async function run(work, background = false) {
  if (busy) return;
  busy = true;
  window.clearTimeout(pollTimer);
  ui.error.hidden = true;
  ui.error.textContent = "";
  updateControls();
  try {
    await work();
  } catch (error) {
    ui.error.textContent = error.message;
    ui.error.hidden = false;
    if (!background) ui.error.focus();
  } finally {
    busy = false;
    updateControls();
    if (token && state === "running") {
      pollTimer = window.setTimeout(() => run(updateStatus, true), 1500);
    }
  }
}

function showProgress(lines, error) {
  const text = lines.join("\n");
  if (ui.progress.textContent !== text) {
    const atEnd = ui.progress.scrollHeight - ui.progress.clientHeight - ui.progress.scrollTop < 8;
    ui.progress.textContent = text;
    ui.progress.hidden = !text;
    if (atEnd) ui.progress.scrollTop = ui.progress.scrollHeight;
  }
  ui.resultError.textContent = error;
  ui.resultError.hidden = !error;
}

async function updateStatus() {
  try {
    const result = await request("/api/status");
    state = result.state;
    if (typeof result.recipe_available === "boolean") recipeAvailable = result.recipe_available;
    if (state !== "idle") clearReview();
    if (ui.status.textContent !== statusNames[state]) ui.status.textContent = statusNames[state];
    showProgress(result.lines, result.error ?? "");
  } catch (error) {
    state = null;
    clearReview();
    if (token) ui.status.textContent = "Status unavailable. Check status before continuing.";
    throw error;
  }
}

function recipeText() {
  const text = ui.recipe.value;
  if (text.length > maxRecipeBytes || new TextEncoder().encode(text).length > maxRecipeBytes) {
    throw new Error("Use a recipe no larger than 64 KiB.");
  }
  return text;
}

function showReview(result) {
  const { plan, resume } = result;
  const approval = plan.eligibility === "planning-only" ? null : result.approval;
  const requiresAcme = plan.tls?.mode === "acme";
  const fields = [];
  ui.reviewHeading.textContent = resume ? "3. Review continuation" : "3. Review installation settings";
  ui.planSummary.textContent = result.summary;
  ui.planJson.parentElement.open = false;
  ui.planJson.textContent = JSON.stringify(plan, null, 2);
  if (resume) {
    ui.reviewNote.textContent = "Re-enter the original private selections. Applying will recheck the existing resources.";
  } else {
    ui.reviewNote.textContent = approval
      ? "Review this exact plan before entering private inputs and applying."
      : "This plan is available for review only.";
  }
  if (approval) {
    for (const [index, field] of result.fields.entries()) {
      const input = document.createElement("input");
      input.id = `private-${index}`;
      input.type = field.secret ? "password" : "text";
      input.autocomplete = "off";
      input.spellcheck = false;
      input.autocapitalize = "off";
      input.required = !field.optional;
      if (input.required && !field.secret) {
        input.pattern = ".*\\S.*";
        input.title = "Enter a non-blank value.";
      }
      const label = document.createElement("label");
      label.htmlFor = input.id;
      label.textContent = field.label;
      const control = document.createElement("div");
      control.className = "control";
      control.append(label, input);
      ui.fields.append(control);
      fields.push({ name: field.name, input });
    }
  }
  review = { approval, fields, requiresAcme, draft: ui.recipe.value, attempt: ui.attempt.value };
  recipeAvailable = !resume;
  reviewedDraft = resume ? null : ui.recipe.value;
  ui.privateInputs.hidden = !fields.length;
  ui.vmHelp.hidden = !plan.guests?.some((guest) => guest.kind === "vm");
  ui.acme.hidden = !approval || !requiresAcme;
  ui.apply.hidden = !approval;
  ui.apply.textContent = resume ? "Resume installation" : "Start installation";
  ui.draftNote.textContent = resume ? "A continuation is under review." : "Current draft reviewed.";
  ui.review.hidden = false;
  ui.reviewHeading.focus();
}

function download(text, filename) {
  const blob = new Blob([text], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

ui.connectForm.addEventListener("submit", (event) => {
  event.preventDefault();
  if (!ui.connect.disabled) run(connect);
});

async function connect() {
  token = ui.token.value.trim();
  ui.token.value = "";
  if (!token) throw new Error("Enter the launch token shown in the launch terminal.");
  ui.status.textContent = "Connecting…";
  try {
    await updateStatus();
    try {
      options = await request("/api/options");
      maxRecipeBytes = options.max_recipe_bytes;
      if (state === "idle" && ui.recipe.value === "") await openGuided();
    } catch (error) {
      // Raw JSON remains usable if bundled guided options are unavailable.
      if (!token) throw error;
      ui.error.textContent = error.message;
      ui.error.hidden = false;
    }
    ui.connection.textContent = "Connected.";
    ui.connectForm.hidden = true;
    if (ui.error.hidden) {
      (state === "idle" ? ui.recipeHeading : ui.activityHeading).focus();
    } else {
      ui.error.focus();
    }
  } catch (error) {
    clearSession();
    ui.connection.textContent = "Not connected.";
    ui.status.textContent = "Waiting for connection.";
    throw error;
  }
}

ui.example.addEventListener("change", updateControls);
ui.guidedEditor.addEventListener("click", () => run(async () => {
  await openGuided();
  ui.recipeForm.querySelector("summary")?.focus();
}));
ui.jsonEditor.addEventListener("click", () => {
  showJson();
  updateControls();
  ui.recipe.focus();
});
ui.loadExample.addEventListener("click", () => run(async () => {
  const example = ui.example.value;
  if (!examples.has(example)) return;
  invalidateReview("Review the example after adapting it to your host.");
  const recipe = await request(`/examples/${example}.json`);
  showJson();
  ui.recipe.value = JSON.stringify(recipe, null, 2) + "\n";
  ui.recipe.focus();
}));

ui.file.addEventListener("change", () => run(async () => {
  const file = ui.file.files[0];
  if (!file) return;
  ui.file.value = "";
  if (file.size > maxRecipeBytes) throw new Error("Use a recipe file no larger than 64 KiB.");
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(await file.arrayBuffer());
  } catch {
    throw new Error("Open a recipe encoded as UTF-8.");
  }
  showJson();
  ui.recipe.value = text;
  invalidateReview("Recipe loaded locally. Review it before applying.");
  ui.recipe.focus();
}));

ui.recipe.addEventListener("input", () => invalidateReview("Draft changed. Review it again before applying."));
ui.attempt.addEventListener("input", () => invalidateReview("Attempt changed. Request a new review before applying."));

ui.plan.addEventListener("click", () => run(async () => {
  invalidateReview("Review the current draft before applying it.");
  showReview(await request("/api/plan", { recipe: recipeText() }));
}));

ui.resumeForm.addEventListener("submit", (event) => {
  event.preventDefault();
  if (!ui.resume.disabled) run(reviewContinuation);
});

async function reviewContinuation() {
  invalidateReview("Review an attempt before applying a continuation.");
  const attempt = ui.attempt.value.trim();
  if (!/^[0-9a-f]{32}$/.test(attempt)) throw new Error("Enter the 32-character hexadecimal attempt ID.");
  showReview(await request("/api/resume", { attempt }));
}

ui.apply.addEventListener("click", () => run(async () => {
  if (!review?.approval) return;
  if (review.draft !== ui.recipe.value || review.attempt !== ui.attempt.value) {
    invalidateReview("Draft changed. Request a new review before applying.");
    throw new Error("The reviewed draft has changed.");
  }
  if (!review.fields.every(({ input }) => input.reportValidity())) return;
  if (review.requiresAcme && !ui.agreement.reportValidity()) return;
  const payload = {
    approval: review.approval,
    confirm: "APPLY",
    acme_agreement: review.requiresAcme && ui.agreement.checked,
    inputs: Object.fromEntries(review.fields
      .filter(({ input }) => input.value !== "")
      .map(({ name, input }) => [name, input.value])),
  };
  clearReview();
  ui.draftNote.textContent = "Apply submitted. Any new Apply requires a new review.";
  ui.status.textContent = "Submitting Apply…";
  ui.activityHeading.focus();
  state = null;
  try {
    await request("/api/apply", payload);
  } catch (error) {
    if (token) ui.status.textContent = "Check status before requesting a new review.";
    throw error;
  }
  await updateStatus();
}));

ui.checkStatus.addEventListener("click", () => run(updateStatus));
ui.exportRecipe.addEventListener("click", () => run(async () => {
  // Another tab can replace the server's pending review. Export this tab's
  // exact reviewed text until there is an accepted installation or reconnect.
  const text = state === "idle" && reviewedDraft !== null
    ? reviewedDraft : await request("/api/recipe", undefined, true);
  download(text, "fledglet-recipe.json");
}));
ui.exportReport.addEventListener("click", () => run(async () => {
  download(JSON.stringify(await request("/api/report"), null, 2) + "\n", "fledglet-report.json");
}));
ui.stop.addEventListener("click", () => run(async () => {
  const result = await request("/api/stop", {});
  if (result?.stopped !== true) throw new Error("The installer did not confirm it stopped. Check the launch terminal.");
  clearSession();
  stopped = true;
  ui.connection.textContent = "Disconnected.";
  ui.status.textContent = "Installer stopped.";
}));

window.addEventListener("pagehide", clearSession);
window.addEventListener("pageshow", ({ persisted }) => {
  if (persisted) window.location.reload();
});
updateControls();
