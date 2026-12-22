/**
 * Make sure two Uint8Arrays are deeply equivalent
 */
export function areEqual(
  array1: Uint8Array<ArrayBuffer>,
  array2: Uint8Array<ArrayBuffer>,
): boolean {
  if (array1.length !== array2.length) {
    return false;
  }

  return array1.every((val, i) => val === array2[i]);
}

/**
 * Join multiple byte sequences into a single byte sequence
 */
export function concat(arrays: Uint8Array<ArrayBuffer>[]): Uint8Array<ArrayBuffer> {
  let pointer = 0;
  const totalLength = arrays.reduce((prev, curr) => prev + curr.length, 0);

  const toReturn = new Uint8Array(totalLength);

  arrays.forEach((arr) => {
    toReturn.set(arr, pointer);
    pointer += arr.length;
  });

  return toReturn;
}
