/**
 * Brand list for display-name spoof detection.
 *
 * Each entry pairs a brand's recognisable names (and common aliases) with
 * the sending domains it legitimately uses. When a From display-name
 * matches an entry but the actual From domain is not one of that entry's
 * domains, we flag display-name spoofing (see ARCHITECTURE.md §6.3).
 *
 * The list is intentionally small at v0.1 — ~55 entries focused on brands
 * that dominate user-reported phishing in Canadian and global inboxes
 * (Big 5 Canadian banks, Canadian telecoms and government, Microsoft /
 * Google / Apple / Amazon, payment processors, delivery carriers). It
 * grows in its own follow-up commits.
 *
 * Maintenance rules:
 *  - `name` is the primary spelling a user sees in a display-name.
 *  - `aliases` are case-insensitive substrings — avoid generic words
 *    ('support', 'account') that produce false positives.
 *  - `domains` are organisational domains. The matcher accepts any
 *    subdomain (e.g. `accountprotection.microsoft.com` matches
 *    `microsoft.com`).
 *  - Always source domains from the brand's published DKIM/DMARC
 *    records where possible, not from inbox observation.
 */
export interface Brand {
  name: string;
  aliases: string[];
  domains: string[];
}

export const BRANDS: readonly Brand[] = [
  // --- Canadian banks ----------------------------------------------------
  { name: 'RBC', aliases: ['Royal Bank', 'Royal Bank of Canada', 'RBC Royal Bank'], domains: ['rbc.com', 'rbcroyalbank.com', 'rbcdirect.com'] },
  { name: 'TD', aliases: ['TD Canada Trust', 'TD Bank', 'TD Ameritrade'], domains: ['td.com', 'tdcanadatrust.com', 'tdbank.com'] },
  { name: 'Scotiabank', aliases: ['Scotia Bank', 'BNS'], domains: ['scotiabank.com', 'scotiaonline.scotiabank.com'] },
  { name: 'BMO', aliases: ['Bank of Montreal', 'BMO Harris'], domains: ['bmo.com', 'bmoharris.com'] },
  { name: 'CIBC', aliases: ['Canadian Imperial Bank of Commerce'], domains: ['cibc.com', 'cibc.ca'] },
  { name: 'National Bank', aliases: ['Banque Nationale', 'National Bank of Canada'], domains: ['nbc.ca', 'banquenationale.ca'] },
  { name: 'Desjardins', aliases: [], domains: ['desjardins.com'] },
  { name: 'Tangerine', aliases: ['Tangerine Bank'], domains: ['tangerine.ca'] },

  // --- Canadian telecoms and utilities ----------------------------------
  { name: 'Rogers', aliases: ['Rogers Communications', 'Rogers Wireless'], domains: ['rogers.com', 'rogers.ca'] },
  { name: 'Bell', aliases: ['Bell Canada', 'Bell Mobility'], domains: ['bell.ca', 'bell.net'] },
  { name: 'Telus', aliases: ['Telus Mobility'], domains: ['telus.com', 'telus.net'] },
  { name: 'Shaw', aliases: ['Shaw Communications'], domains: ['shaw.ca'] },

  // --- Canadian government / post ---------------------------------------
  { name: 'CRA', aliases: ['Canada Revenue Agency', 'Revenu Canada'], domains: ['canada.ca', 'cra-arc.gc.ca'] },
  { name: 'Service Canada', aliases: ['Government of Canada', 'Gouvernement du Canada'], domains: ['canada.ca', 'servicecanada.gc.ca'] },
  { name: 'Canada Post', aliases: ['Postes Canada'], domains: ['canadapost-postescanada.ca', 'canadapost.ca'] },

  // --- Canadian retailers ----------------------------------------------
  { name: 'Loblaws', aliases: ['PC Optimum', 'Loblaw'], domains: ['loblaws.ca', 'pcoptimum.ca'] },
  { name: 'Shoppers Drug Mart', aliases: ['Shoppers'], domains: ['shoppersdrugmart.ca'] },
  { name: 'Canadian Tire', aliases: ['Triangle Rewards'], domains: ['canadiantire.ca', 'triangle.com'] },

  // --- Global technology ------------------------------------------------
  { name: 'Microsoft', aliases: ['Microsoft 365', 'Microsoft Office', 'Microsoft Support', 'Microsoft account team', 'Outlook', 'OneDrive', 'Teams'], domains: ['microsoft.com', 'office.com', 'outlook.com', 'live.com', 'microsoftonline.com', 'sharepointonline.com'] },
  { name: 'Google', aliases: ['Google Account', 'Gmail', 'Google Workspace', 'Google Drive'], domains: ['google.com', 'googlemail.com', 'gmail.com', 'accounts.google.com'] },
  { name: 'Apple', aliases: ['Apple ID', 'iCloud', 'App Store', 'iTunes'], domains: ['apple.com', 'icloud.com', 'me.com'] },
  { name: 'Amazon', aliases: ['Amazon.ca', 'Amazon Web Services', 'AWS', 'Prime Video'], domains: ['amazon.com', 'amazon.ca', 'amazonaws.com', 'aws.amazon.com'] },
  { name: 'Meta', aliases: ['Facebook', 'Instagram', 'WhatsApp'], domains: ['facebook.com', 'facebookmail.com', 'instagram.com', 'whatsapp.com', 'meta.com'] },
  { name: 'LinkedIn', aliases: [], domains: ['linkedin.com'] },
  { name: 'X', aliases: ['Twitter'], domains: ['twitter.com', 'x.com'] },
  { name: 'Dropbox', aliases: [], domains: ['dropbox.com', 'dropboxmail.com'] },
  { name: 'Slack', aliases: [], domains: ['slack.com'] },
  { name: 'Zoom', aliases: [], domains: ['zoom.us'] },
  { name: 'Adobe', aliases: ['Adobe Sign', 'Adobe Document Cloud'], domains: ['adobe.com', 'adobesign.com'] },
  { name: 'DocuSign', aliases: [], domains: ['docusign.com', 'docusign.net'] },
  { name: 'Atlassian', aliases: ['Jira', 'Confluence', 'Trello'], domains: ['atlassian.com', 'atlassian.net'] },
  { name: 'GitHub', aliases: [], domains: ['github.com'] },
  { name: 'Netflix', aliases: [], domains: ['netflix.com'] },
  { name: 'Spotify', aliases: [], domains: ['spotify.com'] },

  // --- Payments and banking (global) ------------------------------------
  { name: 'PayPal', aliases: [], domains: ['paypal.com', 'paypal.ca'] },
  { name: 'Stripe', aliases: [], domains: ['stripe.com'] },
  { name: 'Square', aliases: ['Cash App'], domains: ['squareup.com', 'square.com', 'cash.app'] },
  { name: 'Visa', aliases: [], domains: ['visa.com', 'visa.ca'] },
  { name: 'Mastercard', aliases: [], domains: ['mastercard.com', 'mastercard.ca'] },
  { name: 'American Express', aliases: ['AmEx'], domains: ['americanexpress.com', 'americanexpress.ca'] },
  { name: 'Interac', aliases: ['Interac e-Transfer'], domains: ['interac.ca'] },
  { name: 'HSBC', aliases: [], domains: ['hsbc.com', 'hsbc.ca'] },

  // --- Delivery carriers ------------------------------------------------
  { name: 'DHL', aliases: ['DHL Express'], domains: ['dhl.com'] },
  { name: 'FedEx', aliases: ['Federal Express'], domains: ['fedex.com'] },
  { name: 'UPS', aliases: ['United Parcel Service'], domains: ['ups.com'] },
  { name: 'USPS', aliases: ['United States Postal Service'], domains: ['usps.com'] },
  { name: 'Purolator', aliases: [], domains: ['purolator.com'] },

  // --- Other commonly impersonated --------------------------------------
  { name: 'IRS', aliases: ['Internal Revenue Service'], domains: ['irs.gov'] },
  { name: 'HMRC', aliases: ['His Majesty Revenue and Customs'], domains: ['hmrc.gov.uk'] },
  { name: 'Equifax', aliases: [], domains: ['equifax.com', 'equifax.ca'] },
  { name: 'TransUnion', aliases: [], domains: ['transunion.com', 'transunion.ca'] },
  { name: 'Intuit', aliases: ['QuickBooks', 'TurboTax'], domains: ['intuit.com', 'quickbooks.com', 'turbotax.com'] },
  { name: 'Okta', aliases: [], domains: ['okta.com'] },
];
