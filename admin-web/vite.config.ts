import react from '@vitejs/plugin-react';
import { defineConfig } from 'vite';

const rawBase = process.env.VITE_ADMIN_BASE || '/admin/';
const base = rawBase.endsWith('/') ? rawBase : `${rawBase}/`;

export default defineConfig({
    base,
    plugins: [react()],
    server: {
        proxy: {
            '/admin/api': 'http://127.0.0.1:1430',
        },
    },
});
