// The reference vectors of docs/FORMAT.md section 6. They live here so that the tests and the
// document can be checked against each other.
//
// They use the smallest iteration count the format allows, so that the tests that use them run
// quickly. A file with these values is a valid vault; most tests never write it to disk, though.

export const VECTOR = {
  password: 'correct horse battery staple',
  saltHex: '000102030405060708090a0b0c0d0e0f',
  ivHex: '101112131415161718191a1b',
  iterations: 1000000,
  keyHex: '203fa71df7621c4855d3087a8187165d6d47525d148bb6462b87ced1ca4ed4b2',
  plaintext: '{"accounts":[{"id":"4f2a9c1e","name":"ACME Co:alice@example.com","secret":"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ","issuer":"ACME Co","account":"alice@example.com","algorithm":"SHA-1","digits":6,"period":30,"added":"2026-12-01 10:00:00"}]}',
  data: 'UTwZO7Ec9LEcH2iSsc9O1AF2X4g6K/75g7r9zXUR9KqcyToRdwM0v1WFRV1dMqiI9Kt0Wx210vONGUpPugXEIQjfs4qa9HxWKhGIqn1yc9V1l7kkIuhrFk1IUqydzm5IaK3GJfpm5ICp0ieAUgcpqDbCHEmrKCazwGVQjpVMvwe8EMjdXj7H8i4rjHMzpQbSI134CQzPG0c3LpBcIrtNuztvO5P5iDKCixW9qETLI7kTKkzNpZo5GGI8pDuuR5brr7V9TDqIsnYbVg3jNooUQg+9VbFkvY7mgOHsOXldQmP+mFW2SITb1t2S0DGgEfi1CpKk5Lq6ksha',
  otherPassword: '密码正确·马蹄·电池·订书钉',
  otherKeyHex: '3338c7ba340df52b20cff94ff1ac88c650efa3beb7d9d27948cac27baea4d477',
};

export const vectorEnvelope = () => ({
  format: 'offline-authenticator-vault',
  version: 1,
  kdf: { name: 'PBKDF2', hash: 'SHA-256', salt: Buffer.from(VECTOR.saltHex, 'hex').toString('base64'), iterations: VECTOR.iterations },
  cipher: { name: 'AES-GCM', iv: Buffer.from(VECTOR.ivHex, 'hex').toString('base64') },
  data: VECTOR.data,
});
