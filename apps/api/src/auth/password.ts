import { hash } from '@node-rs/argon2';

export function hashPassword(password: string) {
  return hash(password, {
    algorithm: 2, // Argon2id; the library declares Algorithm as a const enum.
    memoryCost: 19456,
    timeCost: 2,
    parallelism: 1,
    outputLen: 32,
  });
}
