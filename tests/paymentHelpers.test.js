const test = require('node:test');
const assert = require('node:assert/strict');
const {
  normalizeMpesaPhone,
  paymentStatusForResultCode,
} = require('../paymentHelpers');

test('normalizes supported Kenyan M-Pesa phone formats', () => {
  for (const phone of [
    '0712345678',
    '0112345678',
    '712345678',
    '112345678',
    '+254712345678',
    '254112345678',
    '254 712-345-678',
  ]) {
    assert.match(normalizeMpesaPhone(phone), /^254(7|1)\d{8}$/);
  }
});

test('rejects unsupported phone formats', () => {
  for (const phone of ['+254 07 12345678', '254212345678', '071234567', '1234567890', '']) {
    assert.equal(normalizeMpesaPhone(phone), null);
  }
});

test('maps documented STK result codes to payment outcomes', () => {
  assert.equal(paymentStatusForResultCode(0), 'success');
  assert.equal(paymentStatusForResultCode(1032), 'cancelled');
  assert.equal(paymentStatusForResultCode(1037), 'timeout');
  assert.equal(paymentStatusForResultCode(2001), 'failed');
  assert.equal(paymentStatusForResultCode(1), 'failed');
});
