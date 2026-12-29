import { createApiApp } from "./apiApp";

// Exported Express 5 instance bundled to api/index.mjs for Vercel Node.js Serverless Runtime.
const app = createApiApp();

export default app;
