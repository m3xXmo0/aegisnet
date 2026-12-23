import { Dialog } from './Dialog';

export function BlockConfirmation({
  binary,
  decide,
}: {
  binary: string;
  decide: (confirmed: boolean) => void;
}) {
  return (
    <Dialog title={'Block ' + binary + '?'} close={() => decide(false)}>
      <p className="warn" role="alert">
        {binary} is a critical Windows process. Blocking its network access can interrupt sign-in,
        networking, or other essential services.
      </p>
      <div className="submit">
        <button className="button" onClick={() => decide(false)}>
          Cancel
        </button>
        <button className="button danger" onClick={() => decide(true)}>
          Block anyway
        </button>
      </div>
    </Dialog>
  );
}
