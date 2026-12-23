// Check the original input before trimming whitespace or converting to numbers.
export const hasControls = (value: string) => /[\p{Cc}\p{Cf}]/u.test(value);

export function integerInRange(value: string, min: number, max: number) {
  return /^\d+$/.test(value) && Number(value) >= min && Number(value) <= max;
}

export function validExecutable(value: string) {
  if (!/^(?:[a-z]:\\|\\\\[^\\]+\\[^\\]+\\).+\.exe$/i.test(value) || hasControls(value)) return false;
  const parts = value.slice(2).split('\\');
  if (parts[0] === '') parts.shift();
  return parts.every((part) => part && !/[*?":<>|/]|[. ]$/.test(part));
}
