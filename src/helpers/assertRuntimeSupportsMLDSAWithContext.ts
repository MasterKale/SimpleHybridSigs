import { subtleFuture } from './webcrypto.ts';

let contextSupport: Promise<boolean> | undefined;

/**
 * Perform a very basic signing and verification ceremony using ML-DSA with a non-empty context to
 * test whether the runtime supports it. This tests a core requirement of supporting composite
 * algorithms, so the inability to support either should be a blocking failure.
 *
 * This method is designed to only perform this check once per process.
 *
 * @raises DOMException with `NotSupportedError` if any error occur
 *
 * Deno: see https://github.com/denoland/deno/issues/37315
 */
export async function assertRuntimeSupportsMLDSAWithContext(): Promise<void> {
  contextSupport ??= (async (): Promise<boolean> => {
    try {
      const context = Uint8Array.of(1);
      const message = Uint8Array.of(2);
      const { privateKey, publicKey } = await subtleFuture.generateKey('ML-DSA-65', false, [
        'sign',
        'verify',
      ]);
      const signature = await subtleFuture.sign(
        { name: 'ML-DSA-65', context },
        privateKey,
        message,
      );
      return await subtleFuture.verify(
        { name: 'ML-DSA-65', context },
        publicKey,
        signature,
        message,
      );
    } catch (_err) {
      return false;
    }
  })();

  if (!(await contextSupport)) {
    throw new DOMException(
      'This runtime does not support ML-DSA context strings, which composite signatures require (see https://github.com/denoland/deno/issues/37315)',
      'NotSupportedError',
    );
  }
}
