export function InstallModal({
  onClose,
  canPrompt,
  onInstall,
}: {
  onClose: () => void;
  canPrompt: boolean;
  onInstall: () => void;
}) {
  const isIos = /iphone|ipad|ipod/i.test(navigator.userAgent);
  const isAndroid = /android/i.test(navigator.userAgent);

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal stack" onClick={(event) => event.stopPropagation()}>
        <div className="spread">
          <h2 style={{ margin: 0, fontFamily: "var(--serif)" }}>Install Lockwell</h2>
          <button className="btn btn-ghost" type="button" onClick={onClose}>
            Close
          </button>
        </div>
        <p className="muted">
          Install the app for a full-screen vault, offline unlock, and a home-screen icon on this
          phone, tablet, or computer.
        </p>
        {canPrompt ? (
          <button className="btn btn-primary" type="button" onClick={onInstall}>
            Install on this device
          </button>
        ) : null}
        <div>
          <strong>iPhone and iPad</strong>
          <ol className="install-steps">
            <li>Open Lockwell in Safari.</li>
            <li>Tap the Share button.</li>
            <li>Choose Add to Home Screen, then Add.</li>
          </ol>
        </div>
        <div>
          <strong>Android</strong>
          <ol className="install-steps">
            <li>Open Lockwell in Chrome.</li>
            <li>Tap the menu, then Install app or Add to Home screen.</li>
          </ol>
        </div>
        <div>
          <strong>Desktop Chrome, Edge, or Brave</strong>
          <ol className="install-steps">
            <li>Click the install icon in the address bar, or open the browser menu.</li>
            <li>Choose Install Lockwell / Install app.</li>
          </ol>
        </div>
        {isIos || isAndroid ? (
          <p className="tiny muted">
            You are on {isIos ? "iOS" : "Android"}. Follow the matching steps above if the install
            button is unavailable.
          </p>
        ) : null}
      </div>
    </div>
  );
}
