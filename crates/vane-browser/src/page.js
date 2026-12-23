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
  const clickable = () => [...document.querySelectorAll(SELECTOR)].filter(visible);
  const fields = () =>
    [...document.querySelectorAll("input, textarea")].filter(
      e => visible(e) && !e.readOnly && !e.value &&
        !["hidden", "submit", "button", "image", "reset", "file", "checkbox", "radio"].includes(e.type));
  const api = {
    look: () => ({
      url: location.href,
      html: document.documentElement ? document.documentElement.outerHTML : "",
      links: [...document.querySelectorAll("a[href]")].slice(0, 500).map(a => a.href),
    }),
    clickable: () => clickable().slice(0, 80).map(label),
    fields: () => fields().map(e => [e.type || "text", e.name || e.id || e.placeholder || ""]),
    fill: values => {
      fields().forEach((e, i) => {
        if (values[i] === undefined) return;
        // The property setter of the element itself: frameworks replace it on
        // the instance to notice changes.
        const proto = e.tagName === "TEXTAREA" ? HTMLTextAreaElement : HTMLInputElement;
        Object.getOwnPropertyDescriptor(proto.prototype, "value").set.call(e, values[i]);
        for (const type of ["input", "change", "blur"])
          e.dispatchEvent(new Event(type, { bubbles: true }));
      });
    },
    click: wanted => {
      const e = clickable().find(e => label(e) === wanted);
      if (e) e.click();
      return !!e;
    },
  };
  return CALL;
})()
