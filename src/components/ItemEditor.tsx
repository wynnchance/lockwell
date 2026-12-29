import { useState } from "react";
import { DEFAULT_CATEGORIES, isLoginItem, type VaultItem } from "../lib/types";
import { createLogin, createNote, parseTags } from "../lib/vault";
import { GeneratorModal } from "./GeneratorModal";

export function ItemEditor({
  item,
  onClose,
  onSave,
}: {
  item: VaultItem | null;
  onClose: () => void;
  onSave: (item: VaultItem) => void;
}) {
  const [draft, setDraft] = useState<VaultItem>(item ?? createLogin());
  const [showGenerator, setShowGenerator] = useState(false);
  const [tagText, setTagText] = useState(draft.tags.join(", "));

  function update<K extends keyof VaultItem>(key: K, value: VaultItem[K]) {
    setDraft((current) => ({ ...current, [key]: value }));
  }

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <form
        className="modal stack"
        onClick={(event) => event.stopPropagation()}
        onSubmit={(event) => {
          event.preventDefault();
          onSave({ ...draft, tags: parseTags(tagText), title: draft.title.trim() || "Untitled" });
        }}
      >
        <div className="spread">
          <h2 style={{ margin: 0, fontFamily: "var(--serif)" }}>
            {item ? "Edit item" : "New item"}
          </h2>
          <button className="btn btn-ghost" type="button" onClick={onClose}>
            Close
          </button>
        </div>
        <div className="row">
          <button
            className={`chip ${draft.type === "login" ? "active" : ""}`}
            type="button"
            onClick={() =>
              setDraft(
                createLogin({
                  id: draft.id,
                  title: draft.title,
                  category: draft.category,
                  tags: draft.tags,
                  favorite: draft.favorite,
                  createdAt: draft.createdAt,
                  notes: draft.type === "note" ? draft.content : draft.notes,
                }),
              )
            }
          >
            Login
          </button>
          <button
            className={`chip ${draft.type === "note" ? "active" : ""}`}
            type="button"
            onClick={() =>
              setDraft(
                createNote({
                  id: draft.id,
                  title: draft.title,
                  category: draft.category,
                  tags: draft.tags,
                  favorite: draft.favorite,
                  createdAt: draft.createdAt,
                  content: draft.type === "login" ? draft.notes : draft.content,
                }),
              )
            }
          >
            Secure note
          </button>
        </div>
        <label className="field">
          <span>Title</span>
          <input value={draft.title} onChange={(event) => update("title", event.target.value)} required />
        </label>
        {isLoginItem(draft) ? (
          <>
            <label className="field">
              <span>Website URL</span>
              <input
                value={draft.url}
                onChange={(event) =>
                  setDraft({ ...draft, url: event.target.value })
                }
                placeholder="https://example.com"
              />
            </label>
            <label className="field">
              <span>Username or email</span>
              <input
                value={draft.username}
                onChange={(event) => setDraft({ ...draft, username: event.target.value })}
                autoComplete="off"
              />
            </label>
            <label className="field">
              <span>Password</span>
              <div className="row">
                <input
                  value={draft.password}
                  onChange={(event) => setDraft({ ...draft, password: event.target.value })}
                  autoComplete="new-password"
                />
                <button className="btn" type="button" onClick={() => setShowGenerator(true)}>
                  Generate
                </button>
              </div>
            </label>
            <label className="field">
              <span>TOTP secret or otpauth URL</span>
              <input
                value={draft.totpSecret}
                onChange={(event) => setDraft({ ...draft, totpSecret: event.target.value })}
                placeholder="JBSWY3DPEHPK3PXP"
                autoComplete="off"
              />
            </label>
            <label className="field">
              <span>Notes</span>
              <textarea
                value={draft.notes}
                onChange={(event) => setDraft({ ...draft, notes: event.target.value })}
              />
            </label>
          </>
        ) : (
          <label className="field">
            <span>Note</span>
            <textarea
              value={draft.content}
              onChange={(event) => setDraft({ ...draft, content: event.target.value })}
            />
          </label>
        )}
        <label className="field">
          <span>Category</span>
          <input
            list="lockwell-categories"
            value={draft.category}
            onChange={(event) => update("category", event.target.value)}
          />
          <datalist id="lockwell-categories">
            {DEFAULT_CATEGORIES.map((category) => (
              <option key={category} value={category} />
            ))}
          </datalist>
        </label>
        <label className="field">
          <span>Tags, comma separated</span>
          <input value={tagText} onChange={(event) => setTagText(event.target.value)} />
        </label>
        <label className="row">
          <input
            type="checkbox"
            checked={draft.favorite}
            onChange={(event) => update("favorite", event.target.checked)}
          />
          Favorite
        </label>
        <button className="btn btn-primary full" type="submit">
          Save to encrypted vault
        </button>
      </form>
      {showGenerator && isLoginItem(draft) ? (
        <GeneratorModal
          onClose={() => setShowGenerator(false)}
          onUse={(value) => {
            setDraft({ ...draft, password: value });
            setShowGenerator(false);
          }}
        />
      ) : null}
    </div>
  );
}
