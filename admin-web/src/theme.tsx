import {
    createContext,
    useCallback,
    useContext,
    useEffect,
    useMemo,
    useState,
    type ReactNode,
} from 'react';

export type ThemePreference = 'system' | 'light' | 'dark';
export type ResolvedTheme = 'light' | 'dark';

export const THEME_STORAGE_KEY = 'omnivault_admin_theme';

function readStoredTheme(): ThemePreference {
    if (typeof window === 'undefined') return 'system';
    try {
        const stored = window.localStorage.getItem(THEME_STORAGE_KEY);
        if (stored === 'light' || stored === 'dark') return stored;
    } catch {
        // Ignore storage errors in restricted environments
    }
    return 'system';
}

function detectSystemTheme(): ResolvedTheme {
    if (typeof window === 'undefined' || !window.matchMedia) return 'light';
    return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

export function applyColorSchemeMeta(preference: ThemePreference): void {
    if (typeof document === 'undefined') return;
    let meta = document.querySelector<HTMLMetaElement>('meta[name="color-scheme"]');
    if (!meta) {
        meta = document.createElement('meta');
        meta.name = 'color-scheme';
        document.head.appendChild(meta);
    }
    meta.content = preference === 'system' ? 'light dark' : preference;
}

interface ThemeContextValue {
    preference: ThemePreference;
    resolved: ResolvedTheme;
    systemTheme: ResolvedTheme;
    setPreference: (next: ThemePreference) => void;
    cycleTheme: () => void;
}

const ThemeContext = createContext<ThemeContextValue | null>(null);

export function ThemeProvider({ children }: { children: ReactNode }) {
    const [preference, setPreferenceState] = useState<ThemePreference>(() => {
        const initial = readStoredTheme();
        applyColorSchemeMeta(initial);
        return initial;
    });
    const [systemTheme, setSystemTheme] = useState<ResolvedTheme>(() => detectSystemTheme());

    useEffect(() => {
        applyColorSchemeMeta(preference);
    }, [preference]);

    useEffect(() => {
        if (typeof window === 'undefined' || !window.matchMedia) return;
        const mql = window.matchMedia('(prefers-color-scheme: dark)');
        const onChange = (e: MediaQueryListEvent) => {
            setSystemTheme(e.matches ? 'dark' : 'light');
        };
        mql.addEventListener('change', onChange);
        return () => mql.removeEventListener('change', onChange);
    }, []);

    useEffect(() => {
        if (typeof window === 'undefined') return;
        const onStorage = (e: StorageEvent) => {
            if (e.key === THEME_STORAGE_KEY) {
                setPreferenceState(readStoredTheme());
            }
        };
        window.addEventListener('storage', onStorage);
        return () => window.removeEventListener('storage', onStorage);
    }, []);

    const setPreference = useCallback((next: ThemePreference) => {
        setPreferenceState(next);
        applyColorSchemeMeta(next);
        if (typeof window === 'undefined') return;
        try {
            if (next === 'system') {
                window.localStorage.removeItem(THEME_STORAGE_KEY);
            } else {
                window.localStorage.setItem(THEME_STORAGE_KEY, next);
            }
        } catch {
            // Ignore storage errors
        }
    }, []);

    const resolved: ResolvedTheme = preference === 'system' ? systemTheme : preference;

    // Two-state quick toggle per Modern Web Guidance:
    // flips against currently rendered scheme; removes override when returning to system scheme
    const cycleTheme = useCallback(() => {
        const target: ResolvedTheme = resolved === 'dark' ? 'light' : 'dark';
        if (target === systemTheme) {
            setPreference('system');
        } else {
            setPreference(target);
        }
    }, [resolved, systemTheme, setPreference]);

    const value = useMemo<ThemeContextValue>(
        () => ({ preference, resolved, systemTheme, setPreference, cycleTheme }),
        [preference, resolved, systemTheme, setPreference, cycleTheme],
    );

    return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>;
}

export function useTheme(): ThemeContextValue {
    const ctx = useContext(ThemeContext);
    if (!ctx) throw new Error('useTheme must be used within ThemeProvider');
    return ctx;
}
