import type { VaultSnapshot } from "../lib/types";

export function HistoryModal({
  history,
  onClose,
  onRestore,
}: {
  history: VaultSnapshot[];
  onClose: () => void;
  onRestore: (snapshotId: string) => void;
}) {
  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal stack" onClick={(event) => event.stopPropagation()}>
        <div className="spread">
          <h2 style={{ margin: 0, fontFamily: "var(--serif)" }}>Version history</h2>
          <button className="btn btn-ghost" type="button" onClick={onClose}>
            Close
          </button>
        </div>
        <p className="tiny muted">
          Lockwell keeps encrypted snapshots of vault changes for 30 days. Restoring a snapshot
          replaces the current items and recycle bin, then saves a new encrypted revision.
        </p>
        {history.length === 0 ? (
          <div className="empty">No saved versions yet.</div>
        ) : (
          history.map((snapshot) => (
            <div key={snapshot.id} className="banner stack">
              <strong>{new Date(snapshot.savedAt).toLocaleString()}</strong>
              <span className="tiny muted">
                {snapshot.items.length} {snapshot.items.length === 1 ? "item" : "items"} · {snapshot.trash.length} in recycle bin
              </span>
              <button className="btn" type="button" onClick={() => onRestore(snapshot.id)}>
                Restore this version
              </button>
            </div>
          ))
        )}
      </div>
    </div>
  );
}
