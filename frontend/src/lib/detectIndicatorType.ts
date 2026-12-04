const IPV4_PATTERN = /^\d{1,3}(\.\d{1,3}){3}$/
const IPV6_PATTERN = /^[0-9a-f:]+$/i
const HASH_PATTERN = /^[0-9a-f]{32,64}$/i

function isValidIpv4(value: string): boolean {
  if (!IPV4_PATTERN.test(value)) return false
  return value.split(".").every((octet) => Number(octet) >= 0 && Number(octet) <= 255)
}

function isValidIpv6(value: string): boolean {
  return value.includes(":") && IPV6_PATTERN.test(value)
}

export function detectIndicatorType(query: string): "ipv4" | "ipv6" | "url" | "hash" | "domain" {
  if (isValidIpv4(query)) return "ipv4"
  if (isValidIpv6(query)) return "ipv6"
  if (query.includes("://") || query.slice(1).includes("/")) return "url"
  if (HASH_PATTERN.test(query)) return "hash"
  return "domain"
}
