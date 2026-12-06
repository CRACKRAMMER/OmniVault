import { useEffect, useState } from 'react';
import { adminBookCoverUrl, getEphemeralBearer } from '../api.ts';

interface BookCoverThumbProps {
    bookId: string;
    title: string;
    format: string;
    hasCover: boolean;
}

export function BookCoverThumb({ bookId, title, format, hasCover }: BookCoverThumbProps) {
    const [failed, setFailed] = useState(false);
    const [blobSrc, setBlobSrc] = useState<string | null>(null);
    const bearer = getEphemeralBearer();

    useEffect(() => {
        setFailed(false);
    }, [bookId, hasCover]);

    useEffect(() => {
        if (!hasCover || !bearer) {
            setBlobSrc(null);
            return;
        }
        let cancelled = false;
        let objectUrl = '';
        void fetch(adminBookCoverUrl(bookId), {
            headers: { Authorization: `Bearer ${bearer}` },
            credentials: 'same-origin',
        })
            .then(res => (res.ok ? res.blob() : Promise.reject(new Error('missing'))))
            .then(blob => {
                if (cancelled) return;
                objectUrl = URL.createObjectURL(blob);
                setBlobSrc(objectUrl);
            })
            .catch(() => {
                if (!cancelled) setFailed(true);
            });
        return () => {
            cancelled = true;
            if (objectUrl) URL.revokeObjectURL(objectUrl);
        };
    }, [bookId, hasCover, bearer]);

    const fmt = (format || 'book').toUpperCase().slice(0, 4);
    const src = bearer ? blobSrc : adminBookCoverUrl(bookId);

    if (!hasCover || failed || (bearer && !blobSrc)) {
        return (
            <div
                className={`cover-thumb cover-fallback cover-fmt-${(format || 'txt').toLowerCase()}`}
                aria-hidden="true"
                title={title}
            >
                <span className="cover-fmt-tag">{fmt}</span>
            </div>
        );
    }

    return (
        <div className="cover-thumb">
            <img
                src={src || ''}
                alt=""
                loading="lazy"
                onError={() => setFailed(true)}
                className="cover-img"
            />
        </div>
    );
}
