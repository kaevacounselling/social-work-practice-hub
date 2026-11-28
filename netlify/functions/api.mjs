import { getDatabase } from '@netlify/database';
import { createHandler } from '../../lib/api.mjs';
export default async (request, context) => createHandler({sql: (...args) => getDatabase().sql(...args), env:process.env})(request, context);
