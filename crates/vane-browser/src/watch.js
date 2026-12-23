// Notes what a page's scripts read besides the address: messages from other
// windows, stored values, the referrer, and the window name. Values set in
// `planted` are handed out in place of the real ones.
(() => {
  const state = { messages: [], stored: {}, referrer: false, name: false, planted: {} };
  Object.defineProperty(window, Symbol.for('vane'), { value: state });

  const listen = EventTarget.prototype.addEventListener;
  EventTarget.prototype.addEventListener = function (type, listener) {
    if (type === 'message' && listener && (this == null || this === window))
      state.messages.push(String(listener.handleEvent || listener));
    return listen.apply(this == null ? window : this, arguments);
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
