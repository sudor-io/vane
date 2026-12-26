// Helpers evaluated in the page under test. `CALL` is replaced by the call.
(() => {
  const SELECTOR =
    "button, [role=button], [role=tab], [role=menuitem], [onclick], " +
    "input[type=button], input[type=submit], input[type=image], summary, " +
    "a:not([href]), a[href^='#'], a[href^='javascript:']";
  const visible = e => {
    const box = e.getBoundingClientRect();
    return box.width > 0 && box.height > 0 && !e.disabled;
  };
  const label = e =>
    [e.tagName, e.id, e.getAttribute("name"), e.getAttribute("aria-label"),
     e.title, e.type === "password" ? "" : e.value, (e.innerText || "").slice(0, 60),
     e.form && e.form.getAttribute("action")]
      .filter(v => typeof v === "string" && v.trim())
      .join(" ").replace(/\s+/g, " ").trim();
  const state = window[Symbol.for("vane")] || {};
  const found = (state.found = state.found || []);
  // Scripts turn any element into a button. Of nested ones the innermost
  // counts; a listener on the whole page says nothing.
  const scripted = e =>
    (state.listening && state.listening.has(e)) ||
    (/^(LI|DIV|SPAN|TD|TR)$/.test(e.tagName) && getComputedStyle(e).cursor === "pointer" &&
      !(e.parentElement && getComputedStyle(e.parentElement).cursor === "pointer"));
  const clickable = () => {
    const all = [...document.body.querySelectorAll("*")].slice(0, 5000)
      .filter(e => e.matches(SELECTOR) || (scripted(e) && !e.matches("a[href], input, select, textarea, form")))
      .filter(visible);
    const outer = new Set();
    for (const e of all)
      for (let p = e.parentElement; p && !outer.has(p); p = p.parentElement) outer.add(p);
    return all.filter(e => e.matches(SELECTOR) || !outer.has(e));
  };
  const fields = () =>
    [...document.querySelectorAll("input, textarea")].filter(
      e => visible(e) && !e.readOnly && !e.value &&
        !["hidden", "submit", "button", "image", "reset", "file", "checkbox", "radio"].includes(e.type));
  const boxes = () =>
    [...document.querySelectorAll("input, textarea")].filter(
      e => !e.readOnly && !e.disabled && !(e.form && e.form.getAttribute("action")) &&
        (e.tagName === "TEXTAREA" || ["text", "search", "url"].includes(e.type))).slice(0, 6);
  const put = (e, value) => {
    // The property setter of the element itself: frameworks replace it on
    // the instance to notice changes.
    const proto = e.tagName === "TEXTAREA" ? HTMLTextAreaElement : HTMLInputElement;
    Object.getOwnPropertyDescriptor(proto.prototype, "value").set.call(e, value);
    for (const type of ["input", "change", "blur"])
      e.dispatchEvent(new Event(type, { bubbles: true }));
  };
  const api = {
    look: () => ({
      url: location.href,
      html: document.documentElement ? document.documentElement.outerHTML : "",
      links: [...document.querySelectorAll("a[href]")].slice(0, 500).map(a => a.href),
    }),
    // Elements to press that were not there at the last call.
    fresh: () => {
      if (!document.body) return [];
      const known = new Set(found);
      const fresh = clickable().filter(e => !known.has(e)).slice(0, 80);
      // One of a row of like elements: a menu, whose entries replace what is shown.
      const like = (a, b) => a.tagName === b.tagName &&
        (a.parentElement === b.parentElement || (a.classList[0] && a.classList[0] === b.classList[0]));
      return fresh.map(e => [found.push(e) - 1, label(e), fresh.filter(o => like(e, o)).length > 2]);
    },
    // Text boxes that only a script reads: no form sends them to the server.
    boxes: () => boxes().map(e => e.name || e.id || e.placeholder || "text box"),
    // Type into one and press Enter. Returns the buttons close to it.
    type: (index, value) => {
      const e = boxes()[index];
      if (!e) return [];
      put(e, value);
      for (const type of ["keydown", "keypress", "keyup"])
        e.dispatchEvent(new KeyboardEvent(type, { key: "Enter", code: "Enter", keyCode: 13, which: 13, bubbles: true }));
      const all = clickable();
      for (let near = e.parentElement, up = 0; near && up < 4; near = near.parentElement, up++) {
        const close = all.filter(b => near.contains(b));
        if (close.length) return close.slice(0, 3).map(b => [found.push(b) - 1, label(b)]);
      }
      return [];
    },
    fields: () => fields().map(e => [e.type || "text", e.name || e.id || e.placeholder || ""]),
    fill: values => {
      for (const e of document.querySelectorAll("input[type=file]")) {
        if (e.files.length) continue;
        const chosen = new DataTransfer();
        chosen.items.add(new File(["vane"], "vane.txt", { type: "text/plain" }));
        e.files = chosen.files;
        e.dispatchEvent(new Event("change", { bubbles: true }));
      }
      fields().forEach((e, i) => {
        if (values[i] === undefined) return;
        put(e, values[i]);
      });
    },
    click: index => {
      const e = found[index];
      if (!e || !e.isConnected || !visible(e)) return false;
      e.click();
      return true;
    },
  };
  return CALL;
})()
