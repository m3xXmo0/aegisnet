import { useEffect, useRef } from 'react';
import { X } from 'lucide-react';
export function Dialog({
  title,
  close,
  drawer = false,
  children,
  toast,
}: {
  title: string;
  close: () => void;
  drawer?: boolean;
  children: React.ReactNode;
  toast?: string;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    el.showModal();
    return () => el.close();
  }, []);
  return (
    <dialog
      ref={ref}
      aria-label={title}
      className={drawer ? 'drawer' : ''}
      onCancel={(e) => {
        e.preventDefault();
        close();
      }}
    >
      <div className="panelTitle">
        <h2>{title}</h2>
        <button className="icon" title="Close" onClick={close}>
          <X />
        </button>
      </div>
      {children}
      {toast && (
        <div className="dialogNotice" role="status">
          {toast}
        </div>
      )}
    </dialog>
  );
}
