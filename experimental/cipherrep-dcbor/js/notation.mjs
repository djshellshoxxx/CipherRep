// Value notation from ../PROFILE.md, used by the vectors and the line tool.
import { DcborError, DMap } from './dcbor.mjs';

const MAX_NESTING = 256;
const INTEGER = /^i(0|-?[1-9][0-9]*)$/;
const UINT_END = 1n << 64n;

// A malformed value or hex string is a setup error, not a codec error.
export class NotationError extends Error {
  constructor(message) {
    super(message);
    this.name = 'NotationError';
  }
}

export function parseHex(hex) {
  if (hex.length % 2 !== 0 || !/^[0-9a-f]*$/.test(hex)) throw new NotationError('malformed hex');
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i += 1) bytes[i] = Number.parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  return bytes;
}

export const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');

// Step 1: the syntax of the whole text, before any token is converted.
function parseSyntax(text) {
  const tokens = text.split(' ');
  let next = 0;
  function node(nesting) {
    const token = tokens[next];
    next += 1;
    if (token === '[' || token === '{') {
      if (nesting >= MAX_NESTING) throw new NotationError('nesting too deep');
      const close = token === '[' ? ']' : '}';
      const children = [];
      while (tokens[next] !== close) {
        if (next >= tokens.length) throw new NotationError('missing bracket');
        children.push(node(nesting + 1));
      }
      next += 1;
      if (token === '{' && children.length % 2 !== 0) throw new NotationError('map key without a value');
      return { token, children };
    }
    const tag = token?.[0];
    if (tag === 'b' || tag === 't') parseHex(token.slice(1));
    else if (!['T', 'F', 'N'].includes(token) && !INTEGER.test(token ?? '')) {
      throw new NotationError('unknown token');
    }
    return { token };
  }
  const root = node(0);
  if (next !== tokens.length) throw new NotationError('text after the value');
  return root;
}

// Step 2: conversion, tokens from left to right.
function convert({ token, children }) {
  if (token === '[') return children.map(convert);
  if (token === '{') {
    const entries = [];
    for (let i = 0; i < children.length; i += 2) {
      const tag = children[i].token[0];
      if (tag !== 'i' && tag !== 't') throw new DcborError('KEY_TYPE_FORBIDDEN');
      entries.push([convert(children[i]), convert(children[i + 1])]);
    }
    return new DMap(entries);
  }
  if (token === 'T' || token === 'F') return token === 'T';
  if (token === 'N') return null;
  const body = token.slice(1);
  if (token[0] === 'b') return parseHex(body);
  if (token[0] === 't') {
    try {
      return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(parseHex(body));
    } catch {
      throw new DcborError('INVALID_UTF8');
    }
  }
  // Over 20 digits is out of range, so a very long number is never converted.
  const value = body.replace('-', '').length > 20 ? UINT_END : BigInt(body);
  if (value < -UINT_END || value >= UINT_END) throw new DcborError('INT_OUT_OF_RANGE');
  return value;
}

export function parseValue(text) {
  return convert(parseSyntax(text));
}

// The key list of a closed-map request. Anything but valid integers and texts is malformed.
export function parseKeys(text) {
  const root = parseSyntax(text);
  if (root.token !== '[' || root.children.some(({ token }) => token[0] !== 'i' && token[0] !== 't')) {
    throw new NotationError('keys must be an array of integers and texts');
  }
  try {
    return convert(root);
  } catch (error) {
    if (error instanceof DcborError) throw new NotationError(`bad key: ${error.code}`);
    throw error;
  }
}

// Expects a value that decode returned or encode accepts.
export function formatValue(value) {
  const tokens = [];
  (function write(v) {
    if (typeof v === 'bigint') tokens.push(`i${v}`);
    else if (typeof v === 'string') tokens.push(`t${toHex(new TextEncoder().encode(v))}`);
    else if (typeof v === 'boolean') tokens.push(v ? 'T' : 'F');
    else if (v === null) tokens.push('N');
    else if (v instanceof Uint8Array) tokens.push(`b${toHex(v)}`);
    else if (Array.isArray(v)) {
      tokens.push('[');
      v.forEach(write);
      tokens.push(']');
    } else {
      tokens.push('{');
      for (const [key, item] of v.entries) {
        write(key);
        write(item);
      }
      tokens.push('}');
    }
  })(value);
  return tokens.join(' ');
}
