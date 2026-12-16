const FINAL_STATUSES = new Set(['success', 'failed', 'cancelled', 'timeout']);

function normalizeMpesaPhone(input) {
  if (typeof input !== 'string') return null;
  const phone = input.trim().replace(/[\s-]/g, '');
  let normalized;

  if (/^0[17]\d{8}$/.test(phone)) normalized = `254${phone.slice(1)}`;
  else if (/^[17]\d{8}$/.test(phone)) normalized = `254${phone}`;
  else if (/^\+?254[17]\d{8}$/.test(phone)) normalized = phone.replace(/^\+/, '');
  else return null;

  return /^254(7|1)\d{8}$/.test(normalized) ? normalized : null;
}

function paymentStatusForResultCode(value) {
  const code = Number(value);
  if (code === 0) return 'success';
  if (code === 1032) return 'cancelled';
  if (code === 1037) return 'timeout';
  return 'failed';
}

function isFinalPaymentStatus(status) {
  return FINAL_STATUSES.has(status);
}

function timestampToMillis(value) {
  if (value && typeof value.toMillis === 'function') return value.toMillis();
  if (typeof value === 'number') return value;
  if (typeof value === 'string') return Date.parse(value) || 0;
  return 0;
}

module.exports = {
  isFinalPaymentStatus,
  normalizeMpesaPhone,
  paymentStatusForResultCode,
  timestampToMillis,
};
