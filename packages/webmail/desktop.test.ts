import { expect, test } from 'bun:test'
import { webmailOrigin } from './desktop'

test('desktop opens HTTPS mail origins and loopback development servers', () => {
  expect(webmailOrigin('https://mail.example.test/')).toBe('https://mail.example.test')
  expect(webmailOrigin('http://127.0.0.1:5173')).toBe('http://127.0.0.1:5173')
  expect(webmailOrigin('http://[::1]:5173')).toBe('http://[::1]:5173')
  for (const invalid of [
    'http://mail.example.test', 'http://localhost.example.test', 'file:///tmp/index.html',
    'https://user:password@mail.example.test', 'https://mail.example.test/login',
    'https://mail.example.test/?account=alice', 'https://mail.example.test/#token',
  ]) expect(() => webmailOrigin(invalid)).toThrow('MAIL_WEBMAIL_URL must be a webmail origin')
})
