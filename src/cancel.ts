/**
 * The tools/call a piece of work belongs to, and whether the client has
 * cancelled it.
 *
 * The MCP SDK aborts a signal when the client sends notifications/cancelled
 * for a request and then drops the handler's result, but it leaves the
 * handler running. A tool still in its reads (a decimals lookup, a chain
 * check, a token-risk lookup, a wait for the human at the client) would go
 * on to sign and broadcast after the client had called the request off, and
 * the client would never see the hash. pay_x402 has checked its own signal
 * since 1.13.16; since 1.14.37 every tool runs inside this context, and the
 * one place every send and sign passes through, and each local signer, asks
 * it before anything is reserved or signed.
 *
 * A request already handed to the hosted signer, or a transaction already
 * given to a node, cannot be called back: this stops what has not left yet.
 */
import { AsyncLocalStorage } from 'node:async_hooks';

interface ToolCall { tool: string; signal?: AbortSignal }
const calls = new AsyncLocalStorage<ToolCall>();

/** Run one tool call with its cancellation signal in reach of everything it awaits. */
export function runToolCall<T>(tool: string, signal: AbortSignal | undefined, fn: () => Promise<T>): Promise<T> {
  return calls.run({ tool, signal }, fn);
}

/** The cancellation signal of the tool call in progress, when there is one. */
export function toolCallSignal(): AbortSignal | undefined {
  return calls.getStore()?.signal;
}

/** Throws when the client has cancelled the tool call in progress. `stage` says what was about to happen. */
export function assertToolCallLive(stage: string): void {
  const call = calls.getStore();
  if (call?.signal?.aborted) throw new Error(`${call.tool} was cancelled by the client before ${stage}; nothing more was signed or sent.`);
}
