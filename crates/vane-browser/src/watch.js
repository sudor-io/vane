// Notes what a page's scripts read besides the address: messages from other
// windows, stored values, the referrer, and the window name. Values set in
// `planted` are handed out in place of the real ones.
(() => {
  const state = { messages: [], stored: {}, referrer: false, name: false, planted: {} };
  Object.defineProperty(window, Symbol.for('vane'), { value: state });

  // Elements that react to a click without being a button or a link.
  state.listening = new WeakSet();
  const listen = EventTarget.prototype.addEventListener;
  EventTarget.prototype.addEventListener = function (type, listener) {
    if (type === 'click' && this instanceof Element) state.listening.add(this);
    if (type === 'message' && listener && (this == null || this === window))
      state.messages.push(String(listener.handleEvent || listener));
    return listen.apply(this == null ? window : this, arguments);
  };

  // The browser does not show the content of files in a request. The only
  // file ever chosen is `vane.txt`, so forms holding it are written out here.
  const written = form => {
    if (!(form instanceof FormData)) return null;
    const mark = 'vane' + Math.random().toString(16).slice(2);
    const quoted = s => String(s).replace(/"/g, '%22').replace(/[\r\n]/g, ' ');
    let body = '', files = 0;
    for (const [field, value] of form) {
      body += `--${mark}\r\nContent-Disposition: form-data; name="${quoted(field)}"`;
      if (typeof value === 'string') body += `\r\n\r\n${value}\r\n`;
      else if (value.name === 'vane.txt') {
        files++;
        body += '; filename="vane.txt"\r\nContent-Type: text/plain\r\n\r\nvane\r\n';
      } else return null;
    }
    return files ? { type: 'multipart/form-data; boundary=' + mark, body: body + `--${mark}--\r\n` } : null;
  };
  const send = XMLHttpRequest.prototype.send;
  XMLHttpRequest.prototype.send = function (body) {
    const form = written(body);
    if (!form) return send.apply(this, arguments);
    this.setRequestHeader('Content-Type', form.type);
    return send.call(this, form.body);
  };
  const fetched = window.fetch;
  if (fetched)
    window.fetch = function (input, init) {
      const form = init && written(init.body);
      if (!form) return fetched.apply(this, arguments);
      const headers = new Headers(init.headers || {});
      headers.set('Content-Type', form.type);
      return fetched.call(this, input, { ...init, headers, body: form.body });
    };

  const read = Storage.prototype.getItem;
  Storage.prototype.getItem = function (key) {
    const real = read.apply(this, arguments);
    let place;
    try { place = (this === window.localStorage ? 'local:' : 'session:') + key; } catch (e) { return real; }
    if (!(place in state.stored)) state.stored[place] = real;
    return place in state.planted ? state.planted[place] : real;
  };

  const referrer = Object.getOwnPropertyDescriptor(Document.prototype, 'referrer');
  if (referrer && referrer.get)
    Object.defineProperty(Document.prototype, 'referrer', {
      ...referrer,
      get() { state.referrer = true; return referrer.get.call(this); },
    });

  const name = Object.getOwnPropertyDescriptor(window, 'name');
  if (name && name.get && name.configurable)
    Object.defineProperty(window, 'name', {
      ...name,
      get() {
        state.name = true;
        return 'name' in state.planted ? state.planted.name : name.get.call(window);
      },
      set(value) { delete state.planted.name; name.set.call(window, value); },
    });
})();
