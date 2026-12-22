/**
 * A consistent error to raise that highlights this library as the cause
 */
export class SimpleHybridSigsError extends Error {
  constructor({
    message,
    cause,
  }: {
    message: string;
    cause?: Error;
  }) {
    super(message, { cause });
    this.name = 'SimpleHybridSigsError';
  }
}
