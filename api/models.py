from pydantic import BaseModel


class CTRecord(BaseModel):
    subdomain: str
    issuer: str | None = None
    valid_from: str | None = None
    valid_to: str | None = None


class FDNSRecord(BaseModel):
    hostname: str
    ips: list[str] = []
    record_types: list[str] = []
    nameservers: list[str] = []


class WHOISRecord(BaseModel):
    domain: str
    registrar: str | None = None
    created: str | None = None
    expires: str | None = None
    status: str | None = None
    dnssec: str | None = None
    nameservers: list[str] = []
    registrant_org: str | None = None
    registrant_email: str | None = None
    admin_org: str | None = None


class PortRecord(BaseModel):
    ip: str
    port: int
    protocol: str = "tcp"
    service: str | None = None
    status: str | None = None
    entity: str | None = None
    honeypot: bool = False
    date: str | None = None


class JARMRecord(BaseModel):
    ip: str
    port: int
    fingerprint: str
    entity: str | None = None
    asn: str | None = None
    geo_area: str | None = None
    geo_country: str | None = None
    date: str | None = None


class FaviconRecord(BaseModel):
    ip: str
    port: int
    url: str | None = None
    sha1: str | None = None
    sha256: str | None = None
    md5: str | None = None
    murmur3: str | None = None
    entity: str | None = None
    asn: str | None = None
    geo_area: str | None = None
    geo_country: str | None = None
    date: str | None = None


class JA4TScanRecord(BaseModel):
    ip: str
    port: int
    fingerprint: str
    entity: str | None = None
    date: str | None = None


class QuotaInfo(BaseModel):
    remaining: int
    total: int | None = None
    used: int | None = None


class TokenInfo(BaseModel):
    is_set: bool
    prefix: str  # masked display, e.g. "dn_abc..." or ""


class TokenUpdate(BaseModel):
    token: str


class ValidateResult(BaseModel):
    valid: bool
    message: str
    username: str | None = None
    quota_remaining: int | None = None


class DNSTXTRecord(BaseModel):
    hostname: str
    value: str
    date: str | None = None


class DNSMXRecord(BaseModel):
    hostname: str
    value: str
    date: str | None = None


class DNSReverseRecord(BaseModel):
    ip: str
    hostname: str
    date: str | None = None


class CVERecord(BaseModel):
    id: str
    cvss_score: float | None = None
    cvss_version: float | None = None
    epss_score: float | None = None
    epss_percentile: float | None = None
    kev_date_added: str | None = None
    kev_product: str | None = None
    kev_vendor: str | None = None
    kev_ransomware: str | None = None
    summary: str | None = None


class DomainSuggestion(BaseModel):
    domain_display: str
    domain_punycode: str
    subdomain_count: int | None = None
    cidr_count: int | None = None


class BadPortInfo(BaseModel):
    port: int
    service: str | None = None


class ThreatCorrelateRecord(BaseModel):
    ip: str
    hostname: str | None = None
    jarm: str | None = None
    jarm_label: str | None = None
    jarm_category: str | None = None
    favicon_murmur3: str | None = None
    favicon_label: str | None = None
    favicon_category: str | None = None
    ja4tscan: str | None = None
    ja4tscan_label: str | None = None
    ja4tscan_category: str | None = None
    bad_ports: list[BadPortInfo] = []
    is_c2: bool = False
    has_bad_ports: bool = False


