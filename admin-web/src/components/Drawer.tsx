import { useEffect, useId, useRef, type ReactNode } from 'react';
import { X } from 'lucide-react';

interface DrawerProps {
    open: boolean;
    title: string;
    subtitle?: string;
    onClose: () => void;
    closeLabel?: string;
    testId?: string;
    children: ReactNode;
    footer?: ReactNode;
}

/**
 * Accessible slide-over right drawer backed by native `<dialog>.showModal()`.
 * Inherits top-layer rendering, inert background, Esc handling, and focus restoration
 * natively from the browser, with a Safari pointer-outside light-dismiss fallback.
 */
export function Drawer({
    open,
    title,
    subtitle,
    onClose,
    closeLabel = 'Close',
    testId,
    children,
    footer,
}: DrawerProps) {
    const dialogRef = useRef<HTMLDialogElement | null>(null);
    const titleId = useId();
    const pressedOutsideRef = useRef(false);

    useEffect(() => {
        const dialog = dialogRef.current;
        if (!dialog) return;
        if (open) {
            if (!dialog.open) {
                dialog.showModal();
            }
        } else if (dialog.open) {
            dialog.close();
        }
    }, [open]);

    useEffect(() => {
        const dialog = dialogRef.current;
        if (!dialog) return;
        const handleClose = () => {
            dialog.returnValue = '';
            onClose();
        };
        dialog.addEventListener('close', handleClose);
        return () => dialog.removeEventListener('close', handleClose);
    }, [onClose]);

    const isOutsideSheet = (clientX: number, clientY: number): boolean => {
        const dialog = dialogRef.current;
        if (!dialog) return false;
        const rect = dialog.getBoundingClientRect();
        return (
            clientX < rect.left ||
            clientX > rect.right ||
            clientY < rect.top ||
            clientY > rect.bottom
        );
    };

    return (
        <dialog
            ref={dialogRef}
            className="drawer-dialog"
            aria-labelledby={titleId}
            data-testid={testId}
            {...({ closedby: 'any' } as Record<string, string>)}
            onPointerDown={e => {
                pressedOutsideRef.current = isOutsideSheet(e.clientX, e.clientY);
            }}
            onPointerUp={e => {
                if (
                    pressedOutsideRef.current &&
                    isOutsideSheet(e.clientX, e.clientY) &&
                    !('closedBy' in HTMLDialogElement.prototype)
                ) {
                    dialogRef.current?.close();
                }
                pressedOutsideRef.current = false;
            }}
        >
            <div className="drawer-sheet">
                <header className="drawer-header">
                    <div className="drawer-title-group">
                        <h2 id={titleId} className="drawer-title">
                            {title}
                        </h2>
                        {subtitle ? <p className="drawer-subtitle">{subtitle}</p> : null}
                    </div>
                    <button
                        type="button"
                        onClick={() => dialogRef.current?.close()}
                        aria-label={closeLabel}
                        className="icon-btn"
                    >
                        <X size={18} />
                    </button>
                </header>
                <div className="drawer-body">{children}</div>
                {footer ? <footer className="drawer-footer">{footer}</footer> : null}
            </div>
        </dialog>
    );
}
