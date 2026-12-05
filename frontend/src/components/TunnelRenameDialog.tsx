import { useState, type FormEvent } from "react";
import { Modal } from "./Modal";

interface Props {
  currentName: string;
  onClose: () => void;
  onSave: (name: string) => Promise<void>;
}

export function TunnelRenameDialog({ currentName, onClose, onSave }: Props) {
  const [name, setName] = useState(currentName);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const nextName = name.trim();
  const canSave = !saving && nextName !== "" && nextName !== currentName;

  const submit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!canSave) return;
    setError(null);
    setSaving(true);
    try {
      await onSave(nextName);
      onClose();
    } catch (saveError) {
      setError(saveError instanceof Error ? saveError.message : "重命名失败");
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal open onOpenChange={(open) => { if (!open && !saving) onClose(); }} title="重命名隧道" description="更新隧道在列表和详情页中的名称。">
      <form onSubmit={(event) => void submit(event)}>
        <div className="space-y-2 px-7 py-6">
          <label htmlFor="tunnel-display-name" className="text-sm font-medium text-[#34483b]">隧道名称</label>
          <input
            id="tunnel-display-name"
            value={name}
            onChange={(event) => setName(event.target.value)}
            onFocus={(event) => event.target.select()}
            maxLength={80}
            required
            disabled={saving}
            className="h-10 w-full rounded-lg border border-[#d7ded5] px-3 text-sm text-[#203429] focus:border-[#548367] focus:outline-none focus:ring-2 focus:ring-[#d8ebdd]"
          />
          {error ? <p role="alert" className="text-sm text-[#a33e3e]">{error}</p> : null}
        </div>
        <div className="flex justify-end gap-2 border-t border-[#e5e9e2] bg-[#f7f9f5] px-7 py-4">
          <button type="button" onClick={onClose} disabled={saving} className="h-10 rounded-xl border border-[#d7ded5] bg-white px-4 text-sm font-medium text-[#506058] hover:bg-[#f0f3ed]">
            取消
          </button>
          <button type="submit" disabled={!canSave} className="h-10 rounded-xl bg-[#28563b] px-5 text-sm font-semibold text-white hover:bg-[#20462f] disabled:opacity-50">
            {saving ? "保存中" : "保存名称"}
          </button>
        </div>
      </form>
    </Modal>
  );
}
