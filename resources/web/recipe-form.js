"use strict";

// Edit only the fields the operator touches. The JSON editor remains the source
// sent to review; inherited values and placeholders are never written back.
function showRecipeForm(root, draft, options, onEdit, onError) {
  const record = (value) => value !== null && typeof value === "object" && !Array.isArray(value);
  const parts = (path) => path.split(".");
  function get(path) {
    let value = draft;
    for (const key of parts(path)) {
      if (value === undefined) return undefined;
      if (!record(value)) throw new Error("Use Recipe JSON to correct a settings group that is not an object.");
      value = Object.hasOwn(value, key) ? value[key] : undefined;
    }
    return value;
  }

  function set(path, value) {
    const keys = parts(path);
    const key = keys.pop();
    let group = draft;
    for (const part of keys) {
      if (!Object.hasOwn(group, part)) {
        if (value === undefined) return;
        group[part] = {};
      }
      group = group[part];
    }
    if (value === undefined) delete group[key];
    else group[key] = value;
  }

  function redraw(focus) {
    const opened = new Map(Array.from(root.querySelectorAll("details"), (item) => [item.id, item.open]));
    const form = document.createDocumentFragment();
    render(form, opened);
    root.replaceChildren(root.querySelector("legend"), form);
    if (focus) document.getElementById(focus)?.focus();
  }

  function contextual(input, update) {
    try {
      if (update() !== false) onEdit(draft);
      redraw(input.id);
    } catch (error) {
      onError(error);
    }
  }

  function removeForSelection(paths) {
    const present = paths.filter((path) => get(path) !== undefined);
    if (present.length && !window.confirm(`This change removes settings that no longer apply:\n\n${present.join("\n")}\n\nContinue?`)) {
      return false;
    }
    for (const path of present) set(path, undefined);
    return true;
  }

  function section(parent, id, label, opened, initiallyOpen = false) {
    const group = document.createElement("details");
    const summary = document.createElement("summary");
    group.id = `config-${id}`;
    group.open = opened.get(group.id) ?? initiallyOpen;
    summary.textContent = label;
    group.append(summary);
    parent.append(group);
    return group;
  }

  function note(parent, text) {
    const paragraph = document.createElement("p");
    paragraph.className = "note";
    paragraph.textContent = text;
    parent.append(paragraph);
  }

  function control(parent, path, title, input) {
    input.id = `config-${path}`;
    const label = document.createElement("label");
    label.htmlFor = input.id;
    label.textContent = title;
    const row = document.createElement("div");
    row.className = "control";
    row.append(label, input);
    parent.append(row);
  }

  function text(parent, path, title, { kind = "text", placeholder = "", choices, read, write } = {}) {
    const input = document.createElement("input");
    input.type = "text";
    input.autocomplete = "off";
    input.autocapitalize = "off";
    input.spellcheck = false;
    input.placeholder = placeholder;
    const value = read ? read() : get(path);
    if (kind === "list") {
      if (value !== undefined && (!Array.isArray(value) || value.some((entry) => typeof entry !== "string"))) {
        throw new Error("Use Recipe JSON to correct a setting that must be a list of strings.");
      }
      input.value = value?.join(", ") ?? "";
    } else {
      if (value !== undefined && typeof value !== "string" && !(kind === "integer" && typeof value === "number")) {
        throw new Error("Use Recipe JSON to correct a setting that cannot be displayed as text.");
      }
      input.value = value ?? "";
      if (kind === "integer") input.inputMode = "numeric";
    }
    control(parent, path, title, input);
    if (choices) {
      const suggestions = document.createElement("datalist");
      suggestions.id = `${input.id}-choices`;
      for (const item of choices) {
        suggestions.append(Array.isArray(item) ? new Option(item[1], item[0]) : new Option(item, item));
      }
      input.after(suggestions);
      input.setAttribute("list", suggestions.id);
    }
    input.addEventListener("input", () => {
      const raw = input.value;
      let updated = raw || undefined;
      if (kind === "list") updated = raw.split(/[,\s]+/).filter(Boolean);
      if (kind === "integer" && /^-?\d+$/.test(raw) && Number.isSafeInteger(Number(raw))) updated = Number(raw);
      if (write) write(updated);
      else set(path, updated);
      onEdit(draft);
    });
  }

  function choice(parent, path, title, choices, value, update) {
    if (typeof value !== "string") throw new Error("Use Recipe JSON to correct a selection that must be text.");
    const input = document.createElement("select");
    for (const [key, label] of choices) input.append(new Option(label, key));
    if (!choices.some(([key]) => key === value)) input.append(new Option(`Current value: ${value}`, value));
    input.value = value;
    control(parent, path, title, input);
    input.addEventListener("change", () => {
      if (update) contextual(input, () => update(input.value));
      else {
        set(path, input.value);
        onEdit(draft);
      }
    });
  }

  function checkbox(parent, path, title, value, update) {
    if (typeof value !== "boolean") throw new Error("Use Recipe JSON to correct a setting that must be true or false.");
    const input = document.createElement("input");
    input.id = `config-${path}`;
    input.type = "checkbox";
    input.checked = value;
    const label = document.createElement("label");
    label.className = "checkbox";
    label.append(input, title);
    parent.append(label);
    input.addEventListener("change", () => {
      if (update) contextual(input, () => update(input.checked));
      else {
        set(path, input.checked);
        onEdit(draft);
      }
    });
  }

  function network(parent, manager, roles) {
    const methods = [["static", "Static IPv4"], ["dhcp", "Reserved DHCP address"]];
    const method = get("network.defaults.method") ?? "static";
    const shared = document.createElement("details");
    const summary = document.createElement("summary");
    summary.textContent = "Shared network defaults";
    shared.append(summary);
    shared.id = "config-network-defaults";
    parent.append(shared);
    note(shared, "Guests inherit these settings unless overridden. Standalone jails and VMs may need different attachments.");
    choice(shared, "network.defaults.method", "Default address method", methods, method, (value) => {
      set("network.defaults.method", value);
    });
    text(shared, "network.defaults.attachment", "Default attachment");
    text(shared, "network.defaults.gateway", "Default IPv4 gateway (optional)");
    text(shared, "network.defaults.dns", "Default IPv4 DNS resolvers (comma-separated)", { kind: "list" });

    for (const [key, { label, kind }] of Object.entries(roles)) {
      const group = document.createElement("fieldset");
      const legend = document.createElement("legend");
      legend.textContent = `${label} ${kind === "vm" ? "VM" : "jail"}`;
      group.append(legend);
      parent.append(group);
      const path = `network.${key}`;
      const override = get(`${path}.method`);
      const dhcp = (override ?? method) === "dhcp";
      const attachment = manager === "sylve" ? "Sylve switch" : kind === "vm" ? "vm-bhyve switch" : "FreeBSD bridge";
      choice(group, `${path}.method`, "Address method",
        [["", `Use default (${method === "dhcp" ? "reserved DHCP" : "static IPv4"})`], ...methods], override ?? "",
        (value) => set(`${path}.method`, value || undefined));
      text(group, `${path}.attachment`, attachment, { placeholder: "Inherits shared default if blank" });
      if (kind === "jail") text(group, `${path}.hostname`, "Jail hostname (optional)");
      text(group, `${path}.address`, dhcp ? "Reserved IPv4 address" : "IPv4 address and prefix");
      text(group, `${path}.mac`, dhcp ? "DHCP reservation MAC address" : "MAC address (optional)");
      text(group, `${path}.gateway`, "IPv4 gateway (optional)", { placeholder: "Inherits shared default if blank" });
      const dns = `${path}.dns`;
      checkbox(group, `${dns}-override`, "Override shared DNS resolvers", get(dns) !== undefined,
        (enabled) => set(dns, enabled ? [] : undefined));
      if (get(dns) !== undefined) text(group, dns, "IPv4 DNS resolvers (comma-separated; blank for none)", { kind: "list" });
    }
  }

  function apps(parent) {
    const selected = () => {
      const value = get("apps") ?? options.defaults.apps;
      if (!Array.isArray(value) || value.some((app) => typeof app !== "string")) {
        throw new Error("Use Recipe JSON to correct the app list.");
      }
      return value;
    };
    const known = new Set(options.apps.map(([id]) => id));
    note(parent, "Select at most one mail app. Talk HPB/TURN adds the Talk app automatically.");
    for (const [id, label] of options.apps) {
      checkbox(parent, `app-${id}`, label, selected().includes(id), (enabled) => {
        set("apps", enabled ? [...selected(), id] : selected().filter((app) => app !== id));
      });
    }
    text(parent, "additional-apps", "Additional app IDs (comma-separated)", {
      kind: "list", read: () => selected().filter((app) => !known.has(app)),
      write: (extra) => set("apps", [...selected().filter((app) => known.has(app)), ...extra]),
    });
  }

  function vm(parent, path, defaults, { office = false } = {}) {
    const sourcePath = `${path}.image_source`;
    const imagePath = `${path}.image`;
    const source = office ? get(sourcePath) ?? "registry" : "registry";
    const archive = source === "archive";
    if (office) {
      choice(parent, sourcePath, "Image source", [
        ["registry", "Registry (pinned digest)"], ["archive", "Vendor image archive"],
      ], source, (next) => {
        if (!removeForSelection([imagePath])) return false;
        set(sourcePath, next === "registry" ? undefined : next);
      });
    }
    note(parent, archive
      ? "Enter the official repository and tag contained in the archive. Supply the archive path and trusted SHA-256 after review."
      : "Blank fields use the defaults. Override the registry image with an official repository digest.");
    for (const [key, label] of [["cpus", "vCPUs"], ["memory_mb", "Memory (MiB)"], ["disk_gib", "Disk (GiB)"]]) {
      text(parent, `${path}.${key}`, label, { kind: "integer", placeholder: defaults[key] });
    }
    text(parent, imagePath, archive ? "Container image repository and tag" : "Container image digest", {
      placeholder: archive ? `${defaults.image.split("@")[0]}:tag` : defaults.image,
    });
    text(parent, `${path}.docker_subnet`, "Docker IPv4 subnet (CIDR)");
  }

  function render(form, opened) {
    const group = (id, label, open) => section(form, id, label, opened, open);
    const storagePaths = (leaves) => leaves.flatMap((leaf) =>
      ["quota_gib", "names", "properties"].map((key) => `storage.${key}.${leaf}`));
    const defaults = options.defaults;
    const manager = get("manager") ?? "";
    const backend = get("office") ?? defaults.office;
    const defaultOffice = options.office[backend];
    const edition = get(`${backend}.edition`) ?? defaultOffice?.edition;
    const officeKey = Object.keys(options.office).find((key) => {
      const item = options.office[key];
      return item.backend === backend && item.edition === edition;
    });
    if (!officeKey) throw new Error("Use Recipe JSON to correct the office backend or edition.");
    const office = options.office[officeKey];
    const talk = get("talk") ?? defaults.talk;
    const harp = get("harp") ?? defaults.harp;
    const tls = get("tls.mode") ?? defaults.tls.mode;
    const database = get("database") ?? defaults.database;
    const enterprise = get("nextcloud_edition") === "enterprise";

    const site = group("site", "Site and workloads", true);
    choice(site, "manager", "Deployment manager", [
      ["", "Choose a manager"], ["standalone", "Standalone FreeBSD"], ["sylve", "Sylve"],
    ], manager, (next) => {
      if (next === "sylve" && !removeForSelection([
        "storage.dataset_parent", "storage.mount_parent", ...storagePaths(["root", "office-root", "talk-root"]),
      ])) return false;
      set("manager", next || undefined);
    });
    text(site, "hostname", "Public Nextcloud DNS name");
    text(site, "admin_username", "Nextcloud administrator username", { placeholder: defaults.admin_username });
    choice(site, "nextcloud_edition", "Nextcloud Server edition", [
      ["community", "Community (signed public release)"], ["enterprise", "Enterprise (vendor archive)"],
    ], get("nextcloud_edition") ?? "community", (next) => {
      if (!removeForSelection([next === "enterprise" ? "nextcloud_family" : "nextcloud_release"])) return false;
      set("nextcloud_edition", next);
    });
    note(site, "Certificate files, licence keys, vendor archives and credentials are supplied privately after review.");
    const work = group("workloads", "Office, Talk and HaRP", true);
    choice(work, "office", "Office backend and edition",
      Object.entries(options.office).map(([key, item]) => [key, item.label]), officeKey, (key) => {
        const next = options.office[key];
        const remove = [];
        if (backend !== next.backend && backend !== "none") remove.push(backend);
        if (backend === next.backend && edition !== next.edition) remove.push(`${backend}.image`);
        if (next.backend === "none") remove.push("network.office");
        else if (next.kind !== "jail") remove.push("network.office.hostname");
        if (backend === "onlyoffice" && next.backend !== backend) {
          remove.push(...storagePaths(options.office_storage));
        }
        if (!removeForSelection(remove)) return false;
        set("office", next.backend);
        if (next.edition) set(`${next.backend}.edition`, next.edition);
      });
    checkbox(work, "talk", "Talk high-performance backend and TURN", talk, (enabled) => {
      if (!enabled && !removeForSelection(["network.talk", "talk_settings", ...storagePaths(["talk-root"])])) return false;
      set("talk", enabled);
    });
    checkbox(work, "harp", "HaRP for AppAPI and ExApps", harp, (enabled) => {
      if (!enabled && !removeForSelection(["network.harp", "harp_settings"])) return false;
      set("harp", enabled);
    });

    const https = group("https", "HTTPS", true);
    choice(https, "tls.mode", "HTTPS mode", [
      ["acme", "Let’s Encrypt (HTTP-01)"], ["provided", "Supplied certificate"], ["external", "Existing HTTPS reverse proxy"],
    ], tls, (next) => {
      if (next !== "external" && !removeForSelection(["tls.trusted_proxies"])) return false;
      set("tls.mode", next);
    });
    if (tls === "external") {
      text(https, "tls.trusted_proxies", "Trusted proxy IPv4 addresses or CIDRs (comma-separated)", { kind: "list" });
    }

    const networks = group("network", "Guest networking", true);
    note(networks, "Select existing attachments. Configure DHCP reservations, routing, firewall rules and DNS outside fledglet.");
    network(networks, manager, {
      nextcloud: options.roles.nextcloud,
      ...(office.kind && { office: { label: "Office", kind: office.kind } }),
      ...(talk && { talk: options.roles.talk }),
      ...(harp && { harp: options.roles.harp }),
    });

    const settings = group("nextcloud", "Advanced · Nextcloud and guest placement");
    if (enterprise) {
      text(settings, "nextcloud_release", "Exact vendor release", { placeholder: "Match the vendor archive" });
    } else {
      text(settings, "nextcloud_family", "Nextcloud major version", {
        placeholder: get("nextcloud_release")?.split(".")[0] ?? defaults.nextcloud_family,
      });
      if (get("nextcloud_release") !== undefined) {
        text(settings, "nextcloud_release", "Exact release from saved configuration (clear to use latest in major)");
      }
    }
    choice(settings, "web_server", "Web server", [["apache", "Apache"], ["nginx", "Nginx"]],
      get("web_server") ?? defaults.web_server);
    choice(settings, "database", "Database", [["mariadb", "MariaDB"], ["postgresql", "PostgreSQL"]], database, (next) => {
      const oldLeaves = options.storage[database] ?? [];
      if (!removeForSelection(["database_version", ...storagePaths(oldLeaves.filter((leaf) =>
        !options.storage[next].includes(leaf)))])) return false;
      set("database", next);
    });
    text(settings, "php_version", "PHP version (major.minor)", { placeholder: defaults.php_version });
    text(settings, "database_version", database === "mariadb" ? "MariaDB version (major.minor)" : "PostgreSQL major",
      { placeholder: options.database_versions[database] });
    checkbox(settings, "branding", "fledglet theme (colours and background)", get("branding") ?? defaults.branding);
    checkbox(settings, "external_storage", "Administrator-only external storage", get("external_storage") ?? defaults.external_storage);
    text(settings, "timezone", "IANA timezone", { placeholder: "UTC", choices: options.timezones });
    text(settings, "phone_region", "Default phone country code", { choices: options.countries });
    text(settings, "instance", "Instance name (optional)");
    text(settings, "pool", "ZFS pool (optional)");
    text(settings, "jail_release", "FreeBSD jail release (optional)");
    apps(group("apps", "Advanced · Nextcloud apps"));

    const tuning = group("tuning", "Advanced · Nextcloud resources and locale");
    note(tuning, "Blank uses defaults. The PHP-FPM worker count includes any office callback pool.");
    for (const [key, label, value] of options.tuning) {
      text(tuning, `tuning.${key}`, label, { kind: "integer", placeholder: value });
    }
    text(tuning, "locale", "Default locale", { placeholder: "Automatic (or enter e.g. de_DE)" });

    const ssh = group("ssh", "Advanced · Nextcloud jail SSH");
    const sshSettings = get("jail_ssh");
    choice(ssh, "ssh-mode", "Key-only SSH access", [
      ["off", "No SSH account"], ["user", "Unprivileged account"], ["admin", "Jail-local root via doas"],
    ], sshSettings === undefined ? "off" : get("jail_ssh.admin") ? "admin" : "user", (mode) => {
      if (mode === "off") return removeForSelection(["jail_ssh"]);
      set("jail_ssh.admin", mode === "admin");
    });
    if (sshSettings !== undefined) {
      text(ssh, "jail_ssh.username", "SSH username");
      choice(ssh, "jail_ssh.shell", "Shell", [["sh", "FreeBSD sh"], ["zsh", "Zsh"]], get("jail_ssh.shell") ?? "sh");
    }

    if (manager) {
      const standalone = manager === "standalone";
      const storage = group("storage", "Advanced · Jail storage");
      if (standalone) {
        text(storage, "storage.dataset_parent", "ZFS dataset parent (defaults to the pool)");
        text(storage, "storage.mount_parent", "Host mount parent (optional)");
      }
      note(storage, standalone ? "Blank fields keep default names and properties, with no quota."
        : "Sylve manages jail roots and placement. These settings apply to application datasets only.");
      const leaves = [...(options.storage[database] ?? []),
        ...(backend === "onlyoffice" ? options.office_storage : []), ...(talk ? ["talk-root"] : [])];
      for (const leaf of leaves) {
        if (!standalone && ["root", "office-root", "talk-root"].includes(leaf)) continue;
        const dataset = section(storage, `dataset-${leaf}`, leaf, opened);
        text(dataset, `storage.quota_gib.${leaf}`, "Quota (GiB)", { kind: "integer" });
        text(dataset, `storage.names.${leaf}`, "Dataset name");
        text(dataset, `storage.properties.${leaf}.compression`, "Compression", { placeholder: "e.g. lz4 or zstd" });
        text(dataset, `storage.properties.${leaf}.recordsize`, "Record size", { placeholder: "e.g. 32K" });
        text(dataset, `storage.properties.${leaf}.atime`, "Access time", { placeholder: "on or off" });
      }
    }
    if (backend === "onlyoffice") {
      const onlyoffice = group("office-settings", "Advanced · ONLYOFFICE fonts and plugins");
      const link = document.createElement("a");
      link.href = "https://corefonts.sourceforge.net/eula.htm";
      link.target = "_blank";
      link.rel = "noopener noreferrer";
      link.textContent = "Read the Microsoft webfonts licence";
      onlyoffice.append(link);
      checkbox(onlyoffice, "onlyoffice.accept_microsoft_fonts", "Accept the Microsoft webfonts EULA",
        get("onlyoffice.accept_microsoft_fonts") ?? options.onlyoffice_defaults.accept_microsoft_fonts);
      choice(onlyoffice, "onlyoffice.font_profile", "Font profile", [["comprehensive", "Comprehensive"], ["standard", "Standard"]],
        get("onlyoffice.font_profile") ?? options.onlyoffice_defaults.font_profile);
      text(onlyoffice, "onlyoffice.font_directory", "Local font directory (optional public recipe path)");
      text(onlyoffice, "onlyoffice.plugins", "Packaged plugin slugs (comma-separated)", { kind: "list" });
      note(onlyoffice, `Available plugins: ${options.plugins.join(", ")}.`);
    }
    if (office.kind === "vm") {
      const settings = group("office-settings", "Advanced · Office VM");
      vm(settings, backend, office.defaults, { office: true });
      if (backend === "onlyoffice-enterprise") {
        text(settings, `${backend}.version`, "Vendor package version", { placeholder: office.defaults.version });
        text(settings, `${backend}.build`, "Vendor build number", { kind: "integer", placeholder: office.defaults.build });
        note(settings, "Enter both version and build for an archive or a custom image digest.");
      }
    }
    if (talk) {
      const settings = group("talk-settings", "Advanced · Talk endpoints and ports");
      note(settings, "Leave the media address blank to advertise the Talk jail IPv4. Across an edge router, use the reachable IPv4 and preserve media and TURN relay ports.");
      text(settings, "talk_settings.media_address", "Advertised media IPv4");
      text(settings, "talk_settings.turn_hostname", "TURN DNS name");
      for (const [key, label] of [["turn_port", "TURN listener"], ["media_port_min", "Media range start"],
        ["media_port_max", "Media range end"], ["relay_port_min", "TURN relay range start"], ["relay_port_max", "TURN relay range end"]]) {
        text(settings, `talk_settings.${key}`, label, { kind: "integer" });
      }
      text(settings, "talk_settings.forbidden_peer_ips", "Denied relay peer IPv4s (comma-separated)", { kind: "list" });
    }
    if (harp) {
      const settings = group("harp-settings", "Advanced · HaRP VM and callback", tls === "external");
      vm(settings, "harp_settings", options.harp_defaults);
      text(settings, "harp_settings.frp_subnet", "ExApp bridge IPv4 subnet (CIDR)");
      text(settings, "harp_settings.callback_address",
        tls === "external" ? "HTTPS proxy IPv4 reachable from HaRP" : "HTTPS callback IPv4 (optional)");
    }
    for (const details of form.querySelectorAll("details")) {
      details.open = opened.get(details.id) ?? details.open;
    }
  }

  redraw();
}
