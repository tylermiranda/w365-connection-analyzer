import type {
  EdgeInfo,
  PopConfidence,
  PopLocation,
  PopProvider,
  PopRoutingTelemetry,
} from "./types";

export interface GeoCoordEntry {
  code: string;
  label: string;
  city: string;
  country: string;
  lat: number;
  lon: number;
  cloudVendor: "Azure" | "AWS" | "Cloudflare";
  region?: string;
}

/**
 * Curated Azure WVD / Windows 365 service region codes and ARM region slugs.
 */
export const AZURE_REGIONS: Record<string, GeoCoordEntry> = {
  // Americas
  EUS: { code: "EUS", region: "eastus", label: "Azure East US (Ashburn, VA)", city: "Ashburn, VA", country: "US", lat: 39.04, lon: -77.49, cloudVendor: "Azure" },
  EUS2: { code: "EUS2", region: "eastus2", label: "Azure East US 2 (Boydton, VA)", city: "Boydton, VA", country: "US", lat: 36.67, lon: -78.39, cloudVendor: "Azure" },
  CUS: { code: "CUS", region: "centralus", label: "Azure Central US (Des Moines, IA)", city: "Des Moines, IA", country: "US", lat: 41.59, lon: -93.62, cloudVendor: "Azure" },
  NCUS: { code: "NCUS", region: "northcentralus", label: "Azure North Central US (Chicago, IL)", city: "Chicago, IL", country: "US", lat: 41.88, lon: -87.63, cloudVendor: "Azure" },
  SCUS: { code: "SCUS", region: "southcentralus", label: "Azure South Central US (San Antonio, TX)", city: "San Antonio, TX", country: "US", lat: 29.42, lon: -98.49, cloudVendor: "Azure" },
  WCUS: { code: "WCUS", region: "westcentralus", label: "Azure West Central US (Cheyenne, WY)", city: "Cheyenne, WY", country: "US", lat: 41.14, lon: -104.82, cloudVendor: "Azure" },
  WUS: { code: "WUS", region: "westus", label: "Azure West US (San Jose, CA)", city: "San Jose, CA", country: "US", lat: 37.34, lon: -121.89, cloudVendor: "Azure" },
  WUS2: { code: "WUS2", region: "westus2", label: "Azure West US 2 (Quincy, WA)", city: "Quincy, WA", country: "US", lat: 47.23, lon: -119.85, cloudVendor: "Azure" },
  WUS3: { code: "WUS3", region: "westus3", label: "Azure West US 3 (Phoenix, AZ)", city: "Phoenix, AZ", country: "US", lat: 33.45, lon: -112.07, cloudVendor: "Azure" },
  CAC: { code: "CAC", region: "canadacentral", label: "Azure Canada Central (Toronto)", city: "Toronto", country: "CA", lat: 43.65, lon: -79.38, cloudVendor: "Azure" },
  CAE: { code: "CAE", region: "canadaeast", label: "Azure Canada East (Quebec City)", city: "Quebec City", country: "CA", lat: 46.81, lon: -71.21, cloudVendor: "Azure" },
  BRS: { code: "BRS", region: "brazilsouth", label: "Azure Brazil South (Sao Paulo)", city: "Sao Paulo", country: "BR", lat: -23.55, lon: -46.63, cloudVendor: "Azure" },
  MEXC: { code: "MEXC", region: "mexicocentral", label: "Azure Mexico Central (Queretaro)", city: "Queretaro", country: "MX", lat: 20.59, lon: -100.39, cloudVendor: "Azure" },
  // Europe
  NEU: { code: "NEU", region: "northeurope", label: "Azure North Europe (Dublin)", city: "Dublin", country: "IE", lat: 53.35, lon: -6.26, cloudVendor: "Azure" },
  WEU: { code: "WEU", region: "westeurope", label: "Azure West Europe (Amsterdam)", city: "Amsterdam", country: "NL", lat: 52.37, lon: 4.9, cloudVendor: "Azure" },
  UKS: { code: "UKS", region: "uksouth", label: "Azure UK South (London)", city: "London", country: "GB", lat: 51.51, lon: -0.13, cloudVendor: "Azure" },
  UKW: { code: "UKW", region: "ukwest", label: "Azure UK West (Cardiff)", city: "Cardiff", country: "GB", lat: 51.48, lon: -3.18, cloudVendor: "Azure" },
  FRC: { code: "FRC", region: "francecentral", label: "Azure France Central (Paris)", city: "Paris", country: "FR", lat: 48.86, lon: 2.35, cloudVendor: "Azure" },
  GWC: { code: "GWC", region: "germanywestcentral", label: "Azure Germany West Central (Frankfurt)", city: "Frankfurt", country: "DE", lat: 50.11, lon: 8.68, cloudVendor: "Azure" },
  SWN: { code: "SWN", region: "switzerlandnorth", label: "Azure Switzerland North (Zurich)", city: "Zurich", country: "CH", lat: 47.37, lon: 8.54, cloudVendor: "Azure" },
  NOE: { code: "NOE", region: "norwayeast", label: "Azure Norway East (Oslo)", city: "Oslo", country: "NO", lat: 59.91, lon: 10.75, cloudVendor: "Azure" },
  SECE: { code: "SECE", region: "swedencentral", label: "Azure Sweden Central (Gavle)", city: "Gavle", country: "SE", lat: 60.67, lon: 17.14, cloudVendor: "Azure" },
  POL: { code: "POL", region: "polandcentral", label: "Azure Poland Central (Warsaw)", city: "Warsaw", country: "PL", lat: 52.23, lon: 21.01, cloudVendor: "Azure" },
  ITC: { code: "ITC", region: "italynorth", label: "Azure Italy North (Milan)", city: "Milan", country: "IT", lat: 45.46, lon: 9.19, cloudVendor: "Azure" },
  ESP: { code: "ESP", region: "spaincentral", label: "Azure Spain Central (Madrid)", city: "Madrid", country: "ES", lat: 40.42, lon: -3.7, cloudVendor: "Azure" },
  // Asia-Pacific & MEA
  SEA: { code: "SEA", region: "southeastasia", label: "Azure Southeast Asia (Singapore)", city: "Singapore", country: "SG", lat: 1.35, lon: 103.82, cloudVendor: "Azure" },
  EA: { code: "EA", region: "eastasia", label: "Azure East Asia (Hong Kong)", city: "Hong Kong", country: "HK", lat: 22.32, lon: 114.17, cloudVendor: "Azure" },
  JPE: { code: "JPE", region: "japaneast", label: "Azure Japan East (Tokyo)", city: "Tokyo", country: "JP", lat: 35.68, lon: 139.65, cloudVendor: "Azure" },
  JPW: { code: "JPW", region: "japanwest", label: "Azure Japan West (Osaka)", city: "Osaka", country: "JP", lat: 34.69, lon: 135.5, cloudVendor: "Azure" },
  KRC: { code: "KRC", region: "koreacentral", label: "Azure Korea Central (Seoul)", city: "Seoul", country: "KR", lat: 37.57, lon: 126.98, cloudVendor: "Azure" },
  AUE: { code: "AUE", region: "australiaeast", label: "Azure Australia East (Sydney)", city: "Sydney", country: "AU", lat: -33.87, lon: 151.21, cloudVendor: "Azure" },
  AUSE: { code: "AUSE", region: "australiasoutheast", label: "Azure Australia Southeast (Melbourne)", city: "Melbourne", country: "AU", lat: -37.81, lon: 144.96, cloudVendor: "Azure" },
  CIN: { code: "CIN", region: "centralindia", label: "Azure Central India (Pune)", city: "Pune", country: "IN", lat: 18.52, lon: 73.86, cloudVendor: "Azure" },
  SIN: { code: "SIN", region: "southindia", label: "Azure South India (Chennai)", city: "Chennai", country: "IN", lat: 13.08, lon: 80.27, cloudVendor: "Azure" },
  WIN: { code: "WIN", region: "westindia", label: "Azure West India (Mumbai)", city: "Mumbai", country: "IN", lat: 19.08, lon: 72.88, cloudVendor: "Azure" },
  UAE: { code: "UAE", region: "uaenorth", label: "Azure UAE North (Dubai)", city: "Dubai", country: "AE", lat: 25.2, lon: 55.27, cloudVendor: "Azure" },
  ZAN: { code: "ZAN", region: "southafricanorth", label: "Azure South Africa North (Johannesburg)", city: "Johannesburg", country: "ZA", lat: -26.2, lon: 28.05, cloudVendor: "Azure" },
};

const AZURE_SLUG_TO_KEY: Record<string, string> = {};
for (const [key, entry] of Object.entries(AZURE_REGIONS)) {
  AZURE_SLUG_TO_KEY[key.toLowerCase()] = key;
  if (entry.region) AZURE_SLUG_TO_KEY[entry.region.toLowerCase()] = key;
}
// Extra WVD short-code aliases Microsoft emits in x-ms-wvd-service-region or CNAMEs
Object.assign(AZURE_SLUG_TO_KEY, {
  eus: "EUS",
  eus2: "EUS2",
  cus: "CUS",
  cusr: "CUS",
  ncus: "NCUS",
  scus: "SCUS",
  wcus: "WCUS",
  wus: "WUS",
  wus2: "WUS2",
  wus3: "WUS3",
  neu: "NEU",
  weu: "WEU",
  uks: "UKS",
  ukw: "UKW",
  frc: "FRC",
  gwc: "GWC",
  swc: "SWN",
  swn: "SWN",
  ind: "CIN",
  inw: "WIN",
  ins: "SIN",
  uaen: "UAE",
  zan: "ZAN",
  uscentral: "CUS",
  useast: "EUS",
  useast2: "EUS2",
  uswest: "WUS",
  uswest2: "WUS2",
  uswest3: "WUS3",
  ussouthcentral: "SCUS",
  usnorthcentral: "NCUS",
});

/**
 * AWS regions utilized by Citrix Gateway Service PoPs.
 */
export const AWS_REGIONS: Record<string, GeoCoordEntry> = {
  "us-east-1": { code: "us-east-1", region: "us-east-1", label: "AWS US East 1 (N. Virginia)", city: "Ashburn, VA", country: "US", lat: 39.04, lon: -77.49, cloudVendor: "AWS" },
  "us-east-2": { code: "us-east-2", region: "us-east-2", label: "AWS US East 2 (Columbus, OH)", city: "Columbus, OH", country: "US", lat: 39.96, lon: -82.99, cloudVendor: "AWS" },
  "us-west-1": { code: "us-west-1", region: "us-west-1", label: "AWS US West 1 (N. California)", city: "San Jose, CA", country: "US", lat: 37.34, lon: -121.89, cloudVendor: "AWS" },
  "us-west-2": { code: "us-west-2", region: "us-west-2", label: "AWS US West 2 (Oregon)", city: "Boardman, OR", country: "US", lat: 45.84, lon: -119.7, cloudVendor: "AWS" },
  "ca-central-1": { code: "ca-central-1", region: "ca-central-1", label: "AWS Canada Central (Montreal)", city: "Montreal", country: "CA", lat: 45.5, lon: -73.57, cloudVendor: "AWS" },
  "sa-east-1": { code: "sa-east-1", region: "sa-east-1", label: "AWS South America (Sao Paulo)", city: "Sao Paulo", country: "BR", lat: -23.55, lon: -46.63, cloudVendor: "AWS" },
  "eu-west-1": { code: "eu-west-1", region: "eu-west-1", label: "AWS Europe West 1 (Dublin)", city: "Dublin", country: "IE", lat: 53.35, lon: -6.26, cloudVendor: "AWS" },
  "eu-west-2": { code: "eu-west-2", region: "eu-west-2", label: "AWS Europe West 2 (London)", city: "London", country: "GB", lat: 51.51, lon: -0.13, cloudVendor: "AWS" },
  "eu-west-3": { code: "eu-west-3", region: "eu-west-3", label: "AWS Europe West 3 (Paris)", city: "Paris", country: "FR", lat: 48.86, lon: 2.35, cloudVendor: "AWS" },
  "eu-central-1": { code: "eu-central-1", region: "eu-central-1", label: "AWS Europe Central 1 (Frankfurt)", city: "Frankfurt", country: "DE", lat: 50.11, lon: 8.68, cloudVendor: "AWS" },
  "eu-north-1": { code: "eu-north-1", region: "eu-north-1", label: "AWS Europe North 1 (Stockholm)", city: "Stockholm", country: "SE", lat: 59.33, lon: 18.07, cloudVendor: "AWS" },
  "ap-southeast-1": { code: "ap-southeast-1", region: "ap-southeast-1", label: "AWS Asia Pacific (Singapore)", city: "Singapore", country: "SG", lat: 1.35, lon: 103.82, cloudVendor: "AWS" },
  "ap-southeast-2": { code: "ap-southeast-2", region: "ap-southeast-2", label: "AWS Asia Pacific (Sydney)", city: "Sydney", country: "AU", lat: -33.87, lon: 151.21, cloudVendor: "AWS" },
  "ap-northeast-1": { code: "ap-northeast-1", region: "ap-northeast-1", label: "AWS Asia Pacific (Tokyo)", city: "Tokyo", country: "JP", lat: 35.68, lon: 139.65, cloudVendor: "AWS" },
  "ap-northeast-2": { code: "ap-northeast-2", region: "ap-northeast-2", label: "AWS Asia Pacific (Seoul)", city: "Seoul", country: "KR", lat: 37.57, lon: 126.98, cloudVendor: "AWS" },
  "ap-south-1": { code: "ap-south-1", region: "ap-south-1", label: "AWS Asia Pacific (Mumbai)", city: "Mumbai", country: "IN", lat: 19.08, lon: 72.88, cloudVendor: "AWS" },
  "me-south-1": { code: "me-south-1", region: "me-south-1", label: "AWS Middle East (Bahrain)", city: "Manama", country: "BH", lat: 26.22, lon: 50.59, cloudVendor: "AWS" },
  "me-central-1": { code: "me-central-1", region: "me-central-1", label: "AWS Middle East (UAE)", city: "Dubai", country: "AE", lat: 25.2, lon: 55.27, cloudVendor: "AWS" },
  "af-south-1": { code: "af-south-1", region: "af-south-1", label: "AWS Africa (Cape Town)", city: "Cape Town", country: "ZA", lat: -33.92, lon: 18.42, cloudVendor: "AWS" },
};

/**
 * Citrix Gateway Service PoP CNAME token mapping (e.g. az-us-c, aws-us-nc, global-usc).
 */
const CITRIX_CNAME_TOKENS: Record<string, GeoCoordEntry> = {
  "az-us-c": AZURE_REGIONS.CUS,
  "az-us-e": AZURE_REGIONS.EUS,
  "az-us-e2": AZURE_REGIONS.EUS2,
  "az-us-w": AZURE_REGIONS.WUS,
  "az-us-w2": AZURE_REGIONS.WUS2,
  "az-us-sc": AZURE_REGIONS.SCUS,
  "az-us-nc": AZURE_REGIONS.NCUS,
  "az-ca-c": AZURE_REGIONS.CAC,
  "az-br-s": AZURE_REGIONS.BRS,
  "az-eu-w": AZURE_REGIONS.WEU,
  "az-eu-n": AZURE_REGIONS.NEU,
  "az-uk-s": AZURE_REGIONS.UKS,
  "az-fr-c": AZURE_REGIONS.FRC,
  "az-de-wc": AZURE_REGIONS.GWC,
  "az-ch-n": AZURE_REGIONS.SWN,
  "az-ap-se": AZURE_REGIONS.SEA,
  "az-ap-e": AZURE_REGIONS.EA,
  "az-jp-e": AZURE_REGIONS.JPE,
  "az-au-e": AZURE_REGIONS.AUE,
  "az-in-c": AZURE_REGIONS.CIN,
  "az-in-s": AZURE_REGIONS.SIN,
  "az-ae-n": AZURE_REGIONS.UAE,
  "az-za-n": AZURE_REGIONS.ZAN,
  "aws-us-e": AWS_REGIONS["us-east-1"],
  "aws-us-nc": AWS_REGIONS["us-east-2"],
  "aws-us-w": AWS_REGIONS["us-west-2"],
  "aws-us-nw": AWS_REGIONS["us-west-2"],
  "aws-us-sw": AWS_REGIONS["us-west-1"],
  "aws-ca-c": AWS_REGIONS["ca-central-1"],
  "aws-sa-e": AWS_REGIONS["sa-east-1"],
  "aws-eu-w": AWS_REGIONS["eu-west-1"],
  "aws-eu-w2": AWS_REGIONS["eu-west-2"],
  "aws-eu-c": AWS_REGIONS["eu-central-1"],
  "aws-ap-se": AWS_REGIONS["ap-southeast-1"],
  "aws-ap-se2": AWS_REGIONS["ap-southeast-2"],
  "aws-ap-ne": AWS_REGIONS["ap-northeast-1"],
  "aws-ap-s": AWS_REGIONS["ap-south-1"],
  "global-usc": AZURE_REGIONS.CUS,
  "global-use": AZURE_REGIONS.EUS,
  "global-usw": AZURE_REGIONS.WUS2,
  "global-ussc": AZURE_REGIONS.SCUS,
  "global-ca": AZURE_REGIONS.CAC,
  "global-eu": AZURE_REGIONS.WEU,
  "global-uk": AZURE_REGIONS.UKS,
  "global-ap": AZURE_REGIONS.SEA,
  "global-jp": AZURE_REGIONS.JPE,
  "global-au": AZURE_REGIONS.AUE,
  "global-in": AZURE_REGIONS.CIN,
  "global-sa": AZURE_REGIONS.BRS,
};

/**
 * Major global IATA airport / edge PoP coordinates used by Cloudflare (`cf.colo`)
 * and Azure Front Door (`x-msedge-ref` Ref B prefix).
 */
export const IATA_COORDS: Record<string, { city: string; country: string; lat: number; lon: number }> = {
  // North America
  DFW: { city: "Dallas, TX", country: "US", lat: 32.9, lon: -97.04 },
  DAL: { city: "Dallas, TX", country: "US", lat: 32.85, lon: -96.85 },
  ORD: { city: "Chicago, IL", country: "US", lat: 41.97, lon: -87.91 },
  CHI: { city: "Chicago, IL", country: "US", lat: 41.88, lon: -87.63 },
  MCI: { city: "Kansas City, MO", country: "US", lat: 39.3, lon: -94.71 },
  ICT: { city: "Wichita, KS", country: "US", lat: 37.65, lon: -97.43 },
  DEN: { city: "Denver, CO", country: "US", lat: 39.86, lon: -104.67 },
  DSM: { city: "Des Moines, IA", country: "US", lat: 41.53, lon: -93.66 },
  OMA: { city: "Omaha, NE", country: "US", lat: 41.3, lon: -95.89 },
  STL: { city: "St. Louis, MO", country: "US", lat: 38.75, lon: -90.37 },
  MSP: { city: "Minneapolis, MN", country: "US", lat: 44.88, lon: -93.22 },
  IAH: { city: "Houston, TX", country: "US", lat: 29.98, lon: -95.34 },
  AUS: { city: "Austin, TX", country: "US", lat: 30.19, lon: -97.67 },
  SAT: { city: "San Antonio, TX", country: "US", lat: 29.53, lon: -98.47 },
  ATL: { city: "Atlanta, GA", country: "US", lat: 33.64, lon: -84.43 },
  MIA: { city: "Miami, FL", country: "US", lat: 25.79, lon: -80.29 },
  MCO: { city: "Orlando, FL", country: "US", lat: 28.43, lon: -81.31 },
  TPA: { city: "Tampa, FL", country: "US", lat: 27.98, lon: -82.53 },
  CLT: { city: "Charlotte, NC", country: "US", lat: 35.21, lon: -80.94 },
  IAD: { city: "Ashburn, VA", country: "US", lat: 38.94, lon: -77.46 },
  DCA: { city: "Washington, DC", country: "US", lat: 38.85, lon: -77.04 },
  EWR: { city: "Newark, NJ", country: "US", lat: 40.69, lon: -74.17 },
  JFK: { city: "New York, NY", country: "US", lat: 40.64, lon: -73.78 },
  NYC: { city: "New York, NY", country: "US", lat: 40.71, lon: -74.01 },
  PHL: { city: "Philadelphia, PA", country: "US", lat: 39.87, lon: -75.24 },
  BOS: { city: "Boston, MA", country: "US", lat: 42.36, lon: -71.01 },
  DTW: { city: "Detroit, MI", country: "US", lat: 42.21, lon: -83.35 },
  CMH: { city: "Columbus, OH", country: "US", lat: 39.99, lon: -82.89 },
  IND: { city: "Indianapolis, IN", country: "US", lat: 39.72, lon: -86.29 },
  BNA: { city: "Nashville, TN", country: "US", lat: 36.12, lon: -86.68 },
  MEM: { city: "Memphis, TN", country: "US", lat: 35.04, lon: -89.98 },
  LAX: { city: "Los Angeles, CA", country: "US", lat: 33.94, lon: -118.41 },
  SJC: { city: "San Jose, CA", country: "US", lat: 37.36, lon: -121.93 },
  SFO: { city: "San Francisco, CA", country: "US", lat: 37.62, lon: -122.38 },
  SAN: { city: "San Diego, CA", country: "US", lat: 32.73, lon: -117.19 },
  LAS: { city: "Las Vegas, NV", country: "US", lat: 36.08, lon: -115.15 },
  PHX: { city: "Phoenix, AZ", country: "US", lat: 33.43, lon: -112.01 },
  SLC: { city: "Salt Lake City, UT", country: "US", lat: 40.79, lon: -111.98 },
  SEA: { city: "Seattle, WA", country: "US", lat: 47.45, lon: -122.31 },
  PDX: { city: "Portland, OR", country: "US", lat: 45.59, lon: -122.6 },
  HNL: { city: "Honolulu, HI", country: "US", lat: 21.32, lon: -157.92 },
  ANC: { city: "Anchorage, AK", country: "US", lat: 61.17, lon: -149.99 },
  YYZ: { city: "Toronto", country: "CA", lat: 43.68, lon: -79.63 },
  YUL: { city: "Montreal", country: "CA", lat: 45.47, lon: -73.74 },
  YVR: { city: "Vancouver", country: "CA", lat: 49.19, lon: -123.18 },
  YYC: { city: "Calgary", country: "CA", lat: 51.13, lon: -114.01 },
  MEX: { city: "Mexico City", country: "MX", lat: 19.44, lon: -99.07 },
  QRO: { city: "Queretaro", country: "MX", lat: 20.62, lon: -100.19 },
  // South America
  GRU: { city: "Sao Paulo", country: "BR", lat: -23.43, lon: -46.47 },
  GIG: { city: "Rio de Janeiro", country: "BR", lat: -22.81, lon: -43.25 },
  EZE: { city: "Buenos Aires", country: "AR", lat: -34.82, lon: -58.54 },
  SCL: { city: "Santiago", country: "CL", lat: -33.39, lon: -70.79 },
  BOG: { city: "Bogota", country: "CO", lat: 4.7, lon: -74.15 },
  LIM: { city: "Lima", country: "PE", lat: -12.02, lon: -77.11 },
  // Europe
  LHR: { city: "London", country: "GB", lat: 51.47, lon: -0.45 },
  LON: { city: "London", country: "GB", lat: 51.51, lon: -0.13 },
  MAN: { city: "Manchester", country: "GB", lat: 53.35, lon: -2.27 },
  DUB: { city: "Dublin", country: "IE", lat: 53.42, lon: -6.27 },
  AMS: { city: "Amsterdam", country: "NL", lat: 52.31, lon: 4.76 },
  FRA: { city: "Frankfurt", country: "DE", lat: 50.03, lon: 8.57 },
  MUC: { city: "Munich", country: "DE", lat: 48.35, lon: 11.79 },
  DUS: { city: "Dusseldorf", country: "DE", lat: 51.29, lon: 6.77 },
  BER: { city: "Berlin", country: "DE", lat: 52.37, lon: 13.52 },
  CDG: { city: "Paris", country: "FR", lat: 49.01, lon: 2.55 },
  PAR: { city: "Paris", country: "FR", lat: 48.86, lon: 2.35 },
  MRS: { city: "Marseille", country: "FR", lat: 43.44, lon: 5.21 },
  BRU: { city: "Brussels", country: "BE", lat: 50.9, lon: 4.48 },
  ZRH: { city: "Zurich", country: "CH", lat: 47.46, lon: 8.55 },
  GVA: { city: "Geneva", country: "CH", lat: 46.24, lon: 6.11 },
  VIE: { city: "Vienna", country: "AT", lat: 48.11, lon: 16.57 },
  MAD: { city: "Madrid", country: "ES", lat: 40.47, lon: -3.57 },
  BCN: { city: "Barcelona", country: "ES", lat: 41.3, lon: 2.08 },
  LIS: { city: "Lisbon", country: "PT", lat: 38.77, lon: -9.13 },
  MXP: { city: "Milan", country: "IT", lat: 45.63, lon: 8.72 },
  FCO: { city: "Rome", country: "IT", lat: 41.8, lon: 12.24 },
  ARN: { city: "Stockholm", country: "SE", lat: 59.65, lon: 17.92 },
  OSL: { city: "Oslo", country: "NO", lat: 60.19, lon: 11.1 },
  CPH: { city: "Copenhagen", country: "DK", lat: 55.62, lon: 12.66 },
  HEL: { city: "Helsinki", country: "FI", lat: 60.32, lon: 24.96 },
  WAW: { city: "Warsaw", country: "PL", lat: 52.17, lon: 20.97 },
  PRG: { city: "Prague", country: "CZ", lat: 50.1, lon: 14.26 },
  BUD: { city: "Budapest", country: "HU", lat: 47.44, lon: 19.26 },
  ATH: { city: "Athens", country: "GR", lat: 37.94, lon: 23.94 },
  IST: { city: "Istanbul", country: "TR", lat: 41.28, lon: 28.75 },
  // Asia-Pacific & MEA
  SIN: { city: "Singapore", country: "SG", lat: 1.36, lon: 103.99 },
  HKG: { city: "Hong Kong", country: "HK", lat: 22.31, lon: 113.91 },
  NRT: { city: "Tokyo", country: "JP", lat: 35.77, lon: 140.39 },
  HND: { city: "Tokyo", country: "JP", lat: 35.55, lon: 139.78 },
  TYO: { city: "Tokyo", country: "JP", lat: 35.68, lon: 139.65 },
  KIX: { city: "Osaka", country: "JP", lat: 34.43, lon: 135.24 },
  ICN: { city: "Seoul", country: "KR", lat: 37.46, lon: 126.44 },
  TPE: { city: "Taipei", country: "TW", lat: 25.08, lon: 121.23 },
  SYD: { city: "Sydney", country: "AU", lat: -33.95, lon: 151.18 },
  MEL: { city: "Melbourne", country: "AU", lat: -37.67, lon: 144.84 },
  BNE: { city: "Brisbane", country: "AU", lat: -27.38, lon: 153.12 },
  PER: { city: "Perth", country: "AU", lat: -31.94, lon: 115.97 },
  AKL: { city: "Auckland", country: "NZ", lat: -37.01, lon: 174.79 },
  BOM: { city: "Mumbai", country: "IN", lat: 19.09, lon: 72.87 },
  DEL: { city: "New Delhi", country: "IN", lat: 28.56, lon: 77.1 },
  MAA: { city: "Chennai", country: "IN", lat: 12.99, lon: 80.17 },
  BLR: { city: "Bengaluru", country: "IN", lat: 13.2, lon: 77.71 },
  HYD: { city: "Hyderabad", country: "IN", lat: 17.24, lon: 78.43 },
  PNQ: { city: "Pune", country: "IN", lat: 18.58, lon: 73.92 },
  DXB: { city: "Dubai", country: "AE", lat: 25.25, lon: 55.36 },
  AUH: { city: "Abu Dhabi", country: "AE", lat: 24.43, lon: 54.65 },
  DOH: { city: "Doha", country: "QA", lat: 25.27, lon: 51.61 },
  BAH: { city: "Manama", country: "BH", lat: 26.27, lon: 50.63 },
  TLV: { city: "Tel Aviv", country: "IL", lat: 32.01, lon: 34.89 },
  JNB: { city: "Johannesburg", country: "ZA", lat: -26.14, lon: 28.25 },
  CPT: { city: "Cape Town", country: "ZA", lat: -33.97, lon: 18.6 },
};

const CONFIDENCE_RANK: Record<PopConfidence, number> = {
  inferred: 0,
  edge_estimated: 1,
  doh_resolved: 2,
  device_verified: 3,
};

export function popConfidenceRank(c: PopConfidence | undefined | null): number {
  if (!c) return -1;
  return CONFIDENCE_RANK[c] ?? 0;
}

export function lookupAzureRegion(rawCode: string | null | undefined): GeoCoordEntry | null {
  if (!rawCode) return null;
  const cleaned = rawCode.trim().toLowerCase().replace(/[^a-z0-9]/g, "");
  if (!cleaned) return null;
  const key = AZURE_SLUG_TO_KEY[cleaned];
  return key ? AZURE_REGIONS[key] : null;
}

export function lookupAwsRegion(rawCode: string | null | undefined): GeoCoordEntry | null {
  if (!rawCode) return null;
  const cleaned = rawCode.trim().toLowerCase();
  return AWS_REGIONS[cleaned] ?? null;
}

export function lookupIata(rawIata: string | null | undefined): { code: string; city: string; country: string; lat: number; lon: number } | null {
  if (!rawIata) return null;
  const code = rawIata.trim().toUpperCase().slice(0, 3);
  const hit = IATA_COORDS[code];
  if (!hit) return null;
  return { code, ...hit };
}

/**
 * Extracts 3-letter Azure Front Door Edge PoP IATA code from `x-msedge-ref`,
 * e.g. "Ref A: ... Ref B: DFW311000108017 Ref C: ..." -> "DFW".
 */
export function parseAzureEdgeRefHeader(headerValue: string | null | undefined): string | null {
  if (!headerValue) return null;
  const m = headerValue.match(/Ref\s+B:\s*([A-Z]{3})[A-Z0-9]*/i);
  if (m && m[1]) {
    return m[1].toUpperCase();
  }
  return null;
}

/**
 * Extracts WVD / W365 service region code from `x-ms-wvd-service-region` or
 * `set-cookie` domain (`rdgateway-c220-SCUS-r1.wvd.microsoft.com`).
 */
export function parseAzureWvdRegionHeader(
  serviceRegionHeader: string | null | undefined,
  setCookieHeader?: string | null,
): string | null {
  if (serviceRegionHeader && serviceRegionHeader.trim()) {
    const clean = serviceRegionHeader.trim().toUpperCase().replace(/[^A-Z0-9]/g, "");
    if (clean.length >= 2 && clean.length <= 12) {
      return clean;
    }
  }
  if (setCookieHeader) {
    const cookieMatch = setCookieHeader.match(/rdgateway-[^-]+-([A-Z0-9]{2,8})-r\d+\.wvd\.microsoft\.com/i);
    if (cookieMatch && cookieMatch[1]) {
      return cookieMatch[1].toUpperCase();
    }
  }
  return null;
}

/**
 * Extracts an Azure WVD region hint from an `rdweb.wvd.microsoft.com` CNAME chain,
 * e.g. "mrs-cusr0c221-rdweb-prod.wvd-ase-cusr0c221-prod.p.azurewebsites.net" -> "CUS".
 */
export function parseRdwebCnameRegion(cnames: string[]): GeoCoordEntry | null {
  for (const raw of cnames) {
    const lower = raw.toLowerCase().replace(/\.$/, "");
    // Pattern: mrs-<region>r0c... or wvd-ase-<region>r0c...
    const m = lower.match(/(?:mrs|wvd-ase)-([a-z0-9]{2,6}?)r\d+c\d+/);
    if (m && m[1]) {
      const hit = lookupAzureRegion(m[1]);
      if (hit) return hit;
    }
    // Check explicit Azure ARM region names anywhere in CNAME
    for (const [slug, key] of Object.entries(AZURE_SLUG_TO_KEY)) {
      if (slug.length >= 6 && lower.includes(slug)) {
        return AZURE_REGIONS[key];
      }
    }
  }
  return null;
}

/**
 * Parses a Citrix Gateway Service (`global.g.nssvc.net` / `global-s.g.nssvc.net`) CNAME chain
 * into a concrete PopLocation with cloud vendor (Azure vs AWS) and coordinates.
 */
export function parseCitrixCnameChain(
  cnames: string[],
  opts: {
    sourceHost: string;
    resolvedIp?: string | null;
    confidence: PopConfidence;
    latencyMs?: number | null;
  },
): PopLocation | null {
  const cleanedChain = cnames
    .map((c) => c.trim().replace(/\.$/, ""))
    .filter((c) => c.length > 0);
  if (cleanedChain.length === 0) return null;

  let matched: GeoCoordEntry | null = null;
  let tokenCode: string | null = null;

  // 1. Most specific: explicit Azure `.cloudapp.azure.com` or AWS `.elb.<region>.amazonaws.com`
  for (const cname of cleanedChain) {
    const lower = cname.toLowerCase();
    const azMatch = lower.match(/\.([a-z0-9]+)\.cloudapp\.azure\.com$/);
    if (azMatch && azMatch[1]) {
      const hit = lookupAzureRegion(azMatch[1]);
      if (hit) {
        matched = hit;
        tokenCode = azMatch[1];
        break;
      }
    }
    const awsMatch = lower.match(/\.([a-z]{2}-[a-z]+-\d)\.amazonaws\.com$/);
    if (awsMatch && awsMatch[1]) {
      const hit = lookupAwsRegion(awsMatch[1]);
      if (hit) {
        matched = hit;
        tokenCode = awsMatch[1];
        break;
      }
    }
  }

  // 2. Citrix PoP alias (`az-us-c.g.nssvc.net`, `aws-us-nc.g.nssvc.net`, `az-us-c-s.g.nssvc.net`)
  if (!matched) {
    for (const cname of cleanedChain) {
      const lower = cname.toLowerCase();
      const popMatch = lower.match(/^((?:az|aws)-[a-z0-9-]+?)(?:-s)?\.g\.nssvc\.net$/);
      if (popMatch && popMatch[1]) {
        const hit = CITRIX_CNAME_TOKENS[popMatch[1]];
        if (hit) {
          matched = hit;
          tokenCode = popMatch[1];
          break;
        }
      }
    }
  }

  // 3. Akamai regional GTM alias (`global-usc.g.nssvc.net.akadns.net`, `global-s-usc...`)
  if (!matched) {
    for (const cname of cleanedChain) {
      const lower = cname.toLowerCase();
      const gtmMatch = lower.match(/^global-(?:s-)?([a-z0-9]+)\.g\.nssvc\.net\.akadns\.net$/);
      if (gtmMatch && gtmMatch[1]) {
        const key = `global-${gtmMatch[1]}`;
        const hit = CITRIX_CNAME_TOKENS[key];
        if (hit) {
          matched = hit;
          tokenCode = key;
          break;
        }
      }
    }
  }

  if (!matched) {
    const last = cleanedChain[cleanedChain.length - 1];
    return {
      provider: "citrix_gateway",
      code: last.split(".")[0]?.slice(0, 24) || "citrix-pop",
      label: `Citrix PoP (${last.slice(0, 40)})`,
      cloudVendor: last.includes("amazonaws") ? "AWS" : last.includes("azure") ? "Azure" : null,
      region: null,
      city: null,
      country: null,
      latitude: null,
      longitude: null,
      cnameChain: cleanedChain.slice(0, 8),
      resolvedIp: opts.resolvedIp ?? null,
      latencyMs: opts.latencyMs ?? null,
      confidence: opts.confidence,
      sourceHost: opts.sourceHost,
    };
  }

  return {
    provider: "citrix_gateway",
    code: tokenCode ?? matched.code,
    label: `Citrix ${matched.label}`,
    cloudVendor: matched.cloudVendor,
    region: matched.region ?? matched.code,
    city: matched.city,
    country: matched.country,
    latitude: matched.lat,
    longitude: matched.lon,
    cnameChain: cleanedChain.slice(0, 8),
    resolvedIp: opts.resolvedIp ?? null,
    latencyMs: opts.latencyMs ?? null,
    confidence: opts.confidence,
    sourceHost: opts.sourceHost,
  };
}

export function buildPopFromAzureRegion(
  rawCode: string | null | undefined,
  provider: PopProvider,
  confidence: PopConfidence,
  sourceHost?: string | null,
): PopLocation | null {
  const hit = lookupAzureRegion(rawCode);
  if (!hit) return null;
  return {
    provider,
    code: hit.code,
    label: hit.label,
    cloudVendor: "Azure",
    region: hit.region ?? hit.code,
    city: hit.city,
    country: hit.country,
    latitude: hit.lat,
    longitude: hit.lon,
    confidence,
    sourceHost: sourceHost ?? null,
  };
}

export function buildPopFromIata(
  rawIata: string | null | undefined,
  provider: PopProvider,
  confidence: PopConfidence,
  sourceHost?: string | null,
): PopLocation | null {
  const hit = lookupIata(rawIata);
  if (!hit) return null;
  const vendor = provider === "cloudflare" ? "Cloudflare" : "Azure";
  const prefix = provider === "cloudflare" ? "Cloudflare Edge" : "Azure Front Door";
  return {
    provider,
    code: hit.code,
    label: `${prefix} ${hit.code} (${hit.city})`,
    cloudVendor: vendor,
    region: hit.code,
    city: hit.city,
    country: hit.country,
    latitude: hit.lat,
    longitude: hit.lon,
    confidence,
    sourceHost: sourceHost ?? null,
  };
}

/**
 * Great-circle distance in kilometers using the Haversine formula.
 */
export function haversineKm(lat1: number, lon1: number, lat2: number, lon2: number): number {
  const R = 6371;
  const toRad = (deg: number) => (deg * Math.PI) / 180;
  const dLat = toRad(lat2 - lat1);
  const dLon = toRad(lon2 - lon1);
  const a =
    Math.sin(dLat / 2) * Math.sin(dLat / 2) +
    Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon / 2) * Math.sin(dLon / 2);
  const c = 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
  return Math.round(R * c);
}

export function kmToMiles(km: number): number {
  return Math.round(km * 0.621371);
}

/**
 * Theoretical minimum round-trip time over optical fiber (speed of light in silica glass
 * ~204,000 km/s => 2 * d / 204 = d / 102 ms, clamped to >= 1 ms for local PoPs).
 */
export function computeFiberFloorMs(distanceKm: number): number {
  if (!Number.isFinite(distanceKm) || distanceKm < 0) return 1;
  return Math.max(1, Math.round((distanceKm / 102) * 10) / 10);
}

export interface FiberEfficiencyResult {
  distanceKm: number;
  distanceMiles: number;
  fiberFloorMs: number;
  measuredRttMs: number;
  overheadMs: number;
  ratio: number;
  verdict: "optimal" | "normal" | "detour" | "satellite";
  badgeLabel: string;
  explanation: string;
}

export function computeFiberEfficiency(
  distanceKm: number,
  measuredRttMs: number,
  isSatellite = false,
): FiberEfficiencyResult {
  const fiberFloorMs = computeFiberFloorMs(distanceKm);
  const safeRtt = Math.max(1, Math.round(measuredRttMs * 10) / 10);
  const overheadMs = Math.max(0, Math.round((safeRtt - fiberFloorMs) * 10) / 10);
  const ratio = Math.round((safeRtt / Math.max(1, fiberFloorMs)) * 10) / 10;

  let verdict: FiberEfficiencyResult["verdict"];
  let badgeLabel: string;
  let explanation: string;

  if (isSatellite) {
    verdict = "satellite";
    badgeLabel = `Satellite Orbit · ${ratio}x`;
    explanation = "Orbital relay adds fixed propagation overhead above terrestrial fiber.";
  } else if (overheadMs <= 16 || ratio <= 2.1) {
    verdict = "optimal";
    badgeLabel = `Direct Fiber · ${ratio}x`;
    explanation = "Close to the physical speed-of-light floor in fiber with minimal routing overhead.";
  } else if (overheadMs <= 45 || ratio <= 3.5) {
    verdict = "normal";
    badgeLabel = `Normal Routing · ${ratio}x`;
    explanation = "Typical residential/ISP fiber path plus edge and TLS/UDP processing overhead.";
  } else {
    verdict = "detour";
    badgeLabel = `Peering / VPN Detour · ${ratio}x`;
    explanation = `+${overheadMs} ms above physical fiber floor — check for full-tunnel VPN hairpins, SWG proxy routing, or congested Wi-Fi.`;
  }

  return {
    distanceKm,
    distanceMiles: kmToMiles(distanceKm),
    fiberFloorMs,
    measuredRttMs: safeRtt,
    overheadMs,
    ratio,
    verdict,
    badgeLabel,
    explanation,
  };
}

/**
 * Hydrates `distanceKm` and `fiberFloorMs` on every PoP relative to the user's location
 * (and for `hostCloudRegion`, relative to the primary gateway PoP or user location).
 */
export function hydratePopDistances(
  routing: PopRoutingTelemetry,
  edge?: EdgeInfo | null,
): PopRoutingTelemetry {
  const userLoc = routing.userLocation ?? (edge
    ? {
        city: edge.city,
        region: edge.region,
        country: edge.country,
        latitude: edge.latitude ?? null,
        longitude: edge.longitude ?? null,
        isp: edge.asOrganization,
        colo: edge.colo,
      }
    : null);

  // Fallback user coordinates to Cloudflare Edge colo when exact cf.latitude is unavailable
  let userLat = userLoc?.latitude ?? null;
  let userLon = userLoc?.longitude ?? null;
  if ((userLat === null || userLon === null) && userLoc?.colo) {
    const coloHit = lookupIata(userLoc.colo);
    if (coloHit) {
      userLat = coloHit.lat;
      userLon = coloHit.lon;
    }
  }

  const enrichedUser = userLoc
    ? { ...userLoc, latitude: userLat, longitude: userLon }
    : null;

  const enrichNode = (node: PopLocation | null | undefined): PopLocation | null => {
    if (!node) return null;
    if (
      userLat !== null &&
      userLon !== null &&
      node.latitude !== null &&
      node.longitude !== null
    ) {
      const distanceKm = haversineKm(userLat, userLon, node.latitude, node.longitude);
      return {
        ...node,
        distanceKm,
        fiberFloorMs: computeFiberFloorMs(distanceKm),
      };
    }
    return { ...node };
  };

  const cloudflareEdge =
    enrichNode(routing.cloudflareEdge) ??
    (edge?.colo
      ? enrichNode(buildPopFromIata(edge.colo, "cloudflare", "edge_estimated", "Cloudflare Edge"))
      : null);

  const azureAfdEdge = enrichNode(routing.azureAfdEdge);
  const azureW365Gateway = enrichNode(routing.azureW365Gateway);
  const citrixPrimaryPop = enrichNode(routing.citrixPrimaryPop);
  const citrixContinuityPop = enrichNode(routing.citrixContinuityPop);

  // For the 3rd-hop Cloud PC / VDA Host, measure hop distance from gateway PoP when available
  let hostCloudRegion: PopLocation | null = routing.hostCloudRegion ? { ...routing.hostCloudRegion } : null;
  if (hostCloudRegion && hostCloudRegion.latitude !== null && hostCloudRegion.longitude !== null) {
    const gatewayAnchor = azureW365Gateway ?? azureAfdEdge ?? citrixPrimaryPop;
    const refLat = gatewayAnchor?.latitude ?? userLat;
    const refLon = gatewayAnchor?.longitude ?? userLon;
    if (refLat !== null && refLon !== null) {
      const d = haversineKm(refLat, refLon, hostCloudRegion.latitude, hostCloudRegion.longitude);
      hostCloudRegion = {
        ...hostCloudRegion,
        distanceKm: d,
        fiberFloorMs: computeFiberFloorMs(d),
      };
    }
  }

  return {
    userLocation: enrichedUser,
    cloudflareEdge,
    azureAfdEdge,
    azureW365Gateway,
    citrixPrimaryPop,
    citrixContinuityPop,
    hostCloudRegion,
  };
}
