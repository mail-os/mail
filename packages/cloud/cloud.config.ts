import type { CloudConfig } from '@stacksjs/ts-cloud'

/**
 * Mail Server Infrastructure Configuration
 *
 * This file defines the AWS infrastructure for the mail server.
 * Uses ts-cloud for zero-dependency CloudFormation deployments.
 *
 * Environment variables:
 * - CLOUD_ENV: Set the active environment (production, staging, dev)
 * - AWS_REGION: Override the default region
 * - DOMAIN_NAME: Custom domain for the mail server
 * - HOSTED_ZONE_ID: Route53 hosted zone ID
 * - KEY_PAIR_NAME: EC2 key pair for SSH access
 *
 * @see https://github.com/stacksjs/ts-cloud
 */

// Mail server specific configuration (not part of CloudConfig, used for user data script)
const mailConfig = {
  zigVersion: '0.17.0',
  zigSha256: '1cbe9df9f27e6b78d14ccbca43b6703a404ef79ef1c463de901d7f088d4e2026',
  gitRepository: 'https://github.com/mail-os/mail.git',

  ports: {
    ssh: 22,
    smtp: 25,
    smtps: 465,
    submission: 587,
    imap: 143,
    imaps: 993,
    pop3: 110,
    pop3s: 995,
    http: 80,
    https: 443,
    websocket: 8080,
    websocketSecure: 8443,
    dashboard: 3456,
  },

  server: {
    port: 25,
    maxConnections: 1000,
    maxMessageSize: 52428800, // 50MB
    maxRecipients: 100,
    rateLimitPerIp: 100,
    rateLimitPerUser: 200,
  },

  paths: {
    installDir: '/opt/mail',
    configDir: '/etc/mail',
    dataDir: '/var/lib/mail',
    logDir: '/var/log/mail',
    mailDir: '/var/spool/mail',
    backupDir: '/var/lib/mail/backups',
  },

  discord: {
    webhookUrl: process.env.DISCORD_WEBHOOK_URL || '',
  },

  installUtils: [
    'git',
    'wget',
    'curl',
    'htop',
    'vim',
    'amazon-cloudwatch-agent',
    'python3',
    'python3-pip',
    'openssl',
    'cryptsetup',
    'sqlite',
    'fail2ban',
    'bind-utils',
    'certbot',
  ],
}

const envFlag = process.argv.findIndex(argument => argument === '--env' || argument.startsWith('--env='))
const requested = envFlag < 0 ? undefined : process.argv[envFlag].split('=')[1] ?? process.argv[envFlag + 1]
if (envFlag >= 0 && (!requested || requested.startsWith('--')))
  throw new Error('Specify production or dev after --env. Use the staging commands for a Mail staging stack.')
const configured = process.env.CLOUD_ENV || undefined
if (configured && requested && configured !== requested)
  throw new Error('CLOUD_ENV must match --env')
const deploymentEnvironment = requested ?? configured ?? 'production'
if (deploymentEnvironment === 'staging')
  throw new Error('Use bun run generate:staging or bun run deploy:staging for a Mail staging stack')
if (deploymentEnvironment !== 'production' && deploymentEnvironment !== 'dev')
  throw new Error('Mail cloud environment must be production or dev')
const deploymentProfile = {
  dev: { instanceType: 't3.small', volumeSize: 30, monitoring: false, backups: false, logRetention: 7 },
  production: { instanceType: 't3.large', volumeSize: 100, monitoring: true, backups: true, logRetention: 30 },
}[deploymentEnvironment]
const mailSecurityGroups = {
  smtp: {
    ingress: [
      { port: mailConfig.ports.smtp, protocol: 'tcp', cidr: '0.0.0.0/0' },
      { port: mailConfig.ports.smtps, protocol: 'tcp', cidr: '0.0.0.0/0' },
      { port: mailConfig.ports.submission, protocol: 'tcp', cidr: '0.0.0.0/0' },
      { port: mailConfig.ports.imap, protocol: 'tcp', cidr: '0.0.0.0/0' },
      { port: mailConfig.ports.imaps, protocol: 'tcp', cidr: '0.0.0.0/0' },
      { port: mailConfig.ports.pop3, protocol: 'tcp', cidr: '0.0.0.0/0' },
      { port: mailConfig.ports.pop3s, protocol: 'tcp', cidr: '0.0.0.0/0' },
      { port: mailConfig.ports.http, protocol: 'tcp', cidr: '0.0.0.0/0' },
      { port: mailConfig.ports.https, protocol: 'tcp', cidr: '0.0.0.0/0' },
      { port: mailConfig.ports.websocketSecure, protocol: 'tcp', cidr: '0.0.0.0/0' },
    ],
    egress: [{ port: 0, protocol: '-1', cidr: '0.0.0.0/0' }],
  },
}

const config: CloudConfig = {
  project: {
    name: 'Mail Server',
    slug: 'mail-server',
    region: process.env.AWS_REGION || 'us-east-1',
  },

  mode: 'server', // EC2-based deployment for mail server

  environments: {
    production: {
      type: 'production',
      region: process.env.AWS_REGION || 'us-east-1',
      variables: {
        NODE_ENV: 'production',
        LOG_LEVEL: 'info',
        SMTP_PROFILE: 'production',
      },
    },
    staging: {
      type: 'staging',
      region: process.env.AWS_REGION || 'us-east-1',
      variables: {
        NODE_ENV: 'staging',
        LOG_LEVEL: 'debug',
        SMTP_PROFILE: 'staging',
      },
    },
    dev: {
      type: 'development',
      region: process.env.AWS_REGION || 'us-east-1',
      variables: {
        NODE_ENV: 'development',
        LOG_LEVEL: 'debug',
        SMTP_PROFILE: 'dev',
      },
    },
  },

  infrastructure: {
    vpc: {
      cidr: '10.0.0.0/16',
      zones: 2,
      natGateway: false, // Cost savings - using public subnets
    },

    storage: {
      emails: {
        public: false,
        website: false,
        encryption: true,
        versioning: true,
        lifecycleRules: [{
          id: 'archive-email',
          enabled: true,
          transitions: [
            { days: 30, storageClass: 'STANDARD_IA' },
            { days: 90, storageClass: 'GLACIER' },
          ],
        }],
      },
    },

    compute: {
      mode: 'server',
      server: {
        instanceType: deploymentProfile.instanceType,
        userData: generateUserDataScript(mailConfig),
      },
      disk: {
        size: deploymentProfile.volumeSize,
        encrypted: true,
      },
      monitoring: deploymentProfile.monitoring,
      backups: { enabled: deploymentProfile.backups },

      // Keep the instance on the latest release without anyone SSHing in.
      // ts-cloud renders the systemd service, timer and pause switch from these
      // two facts — no unit text belongs in this file. `mail upgrade` supplies
      // the safety: it no-ops when already current, refuses to downgrade, and
      // rolls back a binary that will not start, so the daily check only ever
      // restarts the service when there is genuinely something new.
      appUpdates: [
        { service: 'mail', binary: `${mailConfig.paths.installDir}/mail-server` },
      ],
    },

    email: {
      domain: process.env.DOMAIN_NAME?.replace(/^[^.]*\./, '') || 'example.com',
      hostedZoneId: process.env.HOSTED_ZONE_ID,
      enableDkim: true,
      dkimKeyLength: 'RSA_2048_BIT',
      configurationSet: true,
      dmarcReportingEmail: process.env.DMARC_EMAIL || `admin@${process.env.DOMAIN_NAME?.replace(/^[^.]*\./, '') || 'example.com'}`,
    },

    dns: {
      domain: process.env.DOMAIN_NAME || 'mail.example.com',
      hostedZoneId: process.env.HOSTED_ZONE_ID,
    },

    security: {
      kms: true,
      securityGroups: mailSecurityGroups,
    },

    monitoring: {
      dashboards: true,
      logs: {
        retention: deploymentProfile.logRetention,
      },
      alarms: [
        {
          name: 'HighCPU',
          metric: 'CPUUtilization',
          threshold: 80,
          evaluationPeriods: 2,
        },
        {
          name: 'StatusCheckFailed',
          metric: 'StatusCheckFailed',
          threshold: 1,
          evaluationPeriods: 2,
        },
      ],
    },
  },

  tags: {
    Project: 'Mail Server',
    ManagedBy: 'ts-cloud',
  },
}

/**
 * Generate the EC2 user data script for mail server installation
 */
function generateUserDataScript(cfg: typeof mailConfig): string {
  const installUtils = cfg.installUtils.join(' \\\n  ')

  return `#!/bin/bash
set -e

# Logging
exec > >(tee /var/log/user-data.log | logger -t user-data -s 2>/dev/console) 2>&1
echo "Starting mail server installation at $(date)"

# Update system
echo "Updating system packages..."
dnf update -y

# Install required packages
echo "Installing dependencies..."
dnf install -y \\
  ${installUtils}

# Install Zig
echo "Installing Zig..."
ZIG_VERSION="${cfg.zigVersion}"
ZIG_SHA256="${cfg.zigSha256}"
cd /tmp
wget "https://ziglang.org/download/\${ZIG_VERSION}/zig-x86_64-linux-\${ZIG_VERSION}.tar.xz"
echo "\${ZIG_SHA256}  zig-x86_64-linux-\${ZIG_VERSION}.tar.xz" | sha256sum -c -
tar -xf "zig-x86_64-linux-\${ZIG_VERSION}.tar.xz"
mv "zig-x86_64-linux-\${ZIG_VERSION}" /usr/local/zig
ln -sf /usr/local/zig/zig /usr/local/bin/zig
zig version

# Create mail user and root-owned install directory (prevents mail-server
# from tampering with root-executed upgrade/deploy binaries).
echo "Creating mail-server user..."
useradd -r -s /sbin/nologin -d ${cfg.paths.dataDir} -M mail-server
install -d -m 0755 -o root -g root ${cfg.paths.installDir}

# Clone and build mail server in an isolated root-owned source directory
echo "Cloning mail server repository..."
git clone ${cfg.gitRepository} /usr/local/src/mail
echo "Building mail server..."
cd /usr/local/src/mail/packages/zig
zig build -Doptimize=ReleaseFast

# Install binary owned by root:root 0755 (executable by mail-server, not writable)
install -m 0755 -o root -g root /usr/local/src/mail/packages/zig/zig-out/bin/mail ${cfg.paths.installDir}/mail-server

# Create writable data/spool/log directories owned by mail-server
echo "Creating directories..."
install -d -m 0750 -o mail-server -g mail-server ${cfg.paths.dataDir}
install -d -m 0750 -o mail-server -g mail-server ${cfg.paths.logDir}
install -d -m 0750 -o mail-server -g mail-server ${cfg.paths.mailDir}
install -d -m 0750 -o root -g mail-server ${cfg.paths.configDir}
install -d -m 0750 -o mail-server -g mail-server ${cfg.paths.backupDir}
install -d -m 0750 -o mail-server -g mail-server ${cfg.paths.dataDir}/mail
chown -R mail-server:mail-server ${cfg.paths.mailDir}
chown -R mail-server:mail-server ${cfg.paths.installDir}/mail

# Encrypt every persistent mail path by default. The LUKS2 volume key is
# machine-bound in systemd's encrypted credential store and is never exposed
# to the mail-server service as a persistent plaintext file.
chmod +x ${cfg.paths.installDir}/scripts/setup-encrypted-storage.sh
MAIL_ROOT=${cfg.paths.installDir} \
  MAIL_ENCRYPTED_IMAGE_SIZE="\${MAIL_ENCRYPTED_IMAGE_SIZE:-4G}" \
  ${cfg.paths.installDir}/scripts/setup-encrypted-storage.sh

# Get instance metadata
echo "Getting instance metadata..."
TOKEN=\$(curl -s -X PUT "http://169.254.169.254/latest/api/token" -H "X-aws-ec2-metadata-token-ttl-seconds: 21600")
PUBLIC_IP=\$(curl -s -H "X-aws-ec2-metadata-token: \$TOKEN" http://169.254.169.254/latest/meta-data/public-ipv4)
REGION=\$(curl -s -H "X-aws-ec2-metadata-token: \$TOKEN" http://169.254.169.254/latest/meta-data/placement/region)
DOMAIN_NAME=\${DOMAIN_NAME:-\$(aws ssm get-parameter --name "/mail-server/domain" --region \$REGION --query 'Parameter.Value' --output text 2>/dev/null || echo "")}
HOSTED_ZONE_ID=\${HOSTED_ZONE_ID:-\$(aws ssm get-parameter --name "/mail-server/hosted-zone-id" --region \$REGION --query 'Parameter.Value' --output text 2>/dev/null || echo "")}
MAIL_HOSTNAME=\${DOMAIN_NAME:-mail.example.com}

echo "Public IP: \$PUBLIC_IP"
echo "Domain: \$MAIL_HOSTNAME"
echo "Hosted Zone: \$HOSTED_ZONE_ID"

# Resolve our own mail hostname over loopback. Co-located services (the mail
# server's own webmail/health checks, and any app sharing the box that wants to
# submit mail) otherwise have to reach \$MAIL_HOSTNAME via the public IP — which
# fails on providers that don't hairpin NAT a host back to itself. Clients must
# connect by NAME, not 127.0.0.1, for TLS to verify (the cert CN is
# \$MAIL_HOSTNAME), so this entry makes the name resolve locally while keeping
# the certificate valid. Idempotent.
if ! grep -qE "^127\\.0\\.0\\.1[[:space:]]+\$MAIL_HOSTNAME(\$|[[:space:]])" /etc/hosts; then
  echo "127.0.0.1 \$MAIL_HOSTNAME" >> /etc/hosts
  echo "Added loopback /etc/hosts entry for \$MAIL_HOSTNAME"
fi

# Set up TLS certificates
echo "Setting up TLS certificates..."
if [ -n "\$DOMAIN_NAME" ] && [ "\$DOMAIN_NAME" != "mail.example.com" ]; then
  # Use Let's Encrypt for real domains
  echo "Requesting Let's Encrypt certificate for \$MAIL_HOSTNAME..."
  certbot certonly --standalone --non-interactive --agree-tos \\
    --email admin@\$(echo \$MAIL_HOSTNAME | sed 's/^[^.]*\\.//') \\
    -d \$MAIL_HOSTNAME || {
    echo "Let's Encrypt failed, falling back to self-signed certificate"
    openssl req -x509 -nodes -days 365 -newkey rsa:2048 \\
      -keyout ${cfg.paths.configDir}/mail.key \\
      -out ${cfg.paths.configDir}/mail.crt \\
      -subj "/CN=\$MAIL_HOSTNAME"
  }

  if [ -d "/etc/letsencrypt/live/\$MAIL_HOSTNAME" ]; then
    TLS_CERT="/etc/letsencrypt/live/\$MAIL_HOSTNAME/fullchain.pem"
    TLS_KEY="/etc/letsencrypt/live/\$MAIL_HOSTNAME/privkey.pem"
    # Make certs readable by mail-server user
    chmod 755 /etc/letsencrypt/live/ /etc/letsencrypt/archive/
    chmod 755 /etc/letsencrypt/archive/\$MAIL_HOSTNAME/
    chgrp mail-server /etc/letsencrypt/archive/\$MAIL_HOSTNAME/privkey*.pem
    chmod 640 /etc/letsencrypt/archive/\$MAIL_HOSTNAME/privkey*.pem
  else
    chmod 600 ${cfg.paths.configDir}/mail.key
    chown mail-server:mail-server ${cfg.paths.configDir}/mail.crt ${cfg.paths.configDir}/mail.key
    TLS_CERT="${cfg.paths.configDir}/mail.crt"
    TLS_KEY="${cfg.paths.configDir}/mail.key"
  fi
else
  # Self-signed for dev/testing
  echo "Generating self-signed certificate..."
  openssl req -x509 -nodes -days 365 -newkey rsa:2048 \\
    -keyout ${cfg.paths.configDir}/mail.key \\
    -out ${cfg.paths.configDir}/mail.crt \\
    -subj "/CN=\$MAIL_HOSTNAME"
  chmod 600 ${cfg.paths.configDir}/mail.key
  chown mail-server:mail-server ${cfg.paths.configDir}/mail.*
  TLS_CERT="${cfg.paths.configDir}/mail.crt"
  TLS_KEY="${cfg.paths.configDir}/mail.key"
fi

# Set up SES for email delivery
echo "Configuring SES..."
DELIVERY_METHOD="direct"
if [ -n "\$DOMAIN_NAME" ] && [ "\$DOMAIN_NAME" != "mail.example.com" ]; then
  BASE_DOMAIN=\$(echo \$MAIL_HOSTNAME | sed 's/^[^.]*\\.//')

  # Verify domain identity in SES
  echo "Verifying domain \$BASE_DOMAIN in SES..."
  aws ses verify-domain-identity --domain \$BASE_DOMAIN --region \$REGION 2>/dev/null || true

  # Enable DKIM signing
  echo "Enabling DKIM for \$BASE_DOMAIN..."
  DKIM_TOKENS=\$(aws ses verify-domain-dkim --domain \$BASE_DOMAIN --region \$REGION --query 'DkimTokens' --output text 2>/dev/null || echo "")

  if [ -n "\$HOSTED_ZONE_ID" ] && [ -n "\$DKIM_TOKENS" ]; then
    # Add DKIM CNAME records to Route 53
    echo "Adding DKIM records to Route 53..."
    for DKIM_TOKEN in \$DKIM_TOKENS; do
      aws route53 change-resource-record-sets --hosted-zone-id \$HOSTED_ZONE_ID --change-batch "{
        \\"Changes\\": [{
          \\"Action\\": \\"UPSERT\\",
          \\"ResourceRecordSet\\": {
            \\"Name\\": \\"\${DKIM_TOKEN}._domainkey.\${BASE_DOMAIN}\\",
            \\"Type\\": \\"CNAME\\",
            \\"TTL\\": 300,
            \\"ResourceRecords\\": [{
              \\"Value\\": \\"\${DKIM_TOKEN}.dkim.amazonses.com\\"
            }]
          }
        }]
      }" 2>/dev/null || true
    done
  fi

  DELIVERY_METHOD="ses"
fi

# Set up DNS records (SPF, DMARC, MX, A, rDNS)
if [ -n "\$HOSTED_ZONE_ID" ] && [ -n "\$DOMAIN_NAME" ]; then
  BASE_DOMAIN=\$(echo \$MAIL_HOSTNAME | sed 's/^[^.]*\\.//')

  echo "Configuring DNS records in Route 53..."

  # Get existing TXT records for the base domain (to preserve non-SPF values)
  EXISTING_TXT_JSON=\$(aws route53 list-resource-record-sets --hosted-zone-id "\$HOSTED_ZONE_ID" \\
    --query "ResourceRecordSets[?Name=='\${BASE_DOMAIN}.' && Type=='TXT'].ResourceRecords[].Value" \\
    --output json 2>/dev/null || echo "[]")

  # Build Route 53 ChangeBatch safely via Python JSON encoding
  MAIL_HOSTNAME="\$MAIL_HOSTNAME" BASE_DOMAIN="\$BASE_DOMAIN" PUBLIC_IP="\$PUBLIC_IP" EXISTING_TXT_JSON="\$EXISTING_TXT_JSON" \\
    python3 - <<'PYDNS' > /tmp/mail-dns-batch.json
import json, os

mail_host = os.environ["MAIL_HOSTNAME"]
base_domain = os.environ["BASE_DOMAIN"]
public_ip = os.environ["PUBLIC_IP"]
existing = json.loads(os.environ.get("EXISTING_TXT_JSON") or "[]")

txt_values = [{"Value": f'"v=spf1 ip4:{public_ip} include:amazonses.com ~all"'}]
for val in existing:
    if isinstance(val, str) and "spf" not in val.lower():
        txt_values.append({"Value": val})

batch = {
    "Changes": [
        {
            "Action": "UPSERT",
            "ResourceRecordSet": {
                "Name": mail_host,
                "Type": "A",
                "TTL": 300,
                "ResourceRecords": [{"Value": public_ip}],
            },
        },
        {
            "Action": "UPSERT",
            "ResourceRecordSet": {
                "Name": base_domain,
                "Type": "MX",
                "TTL": 300,
                "ResourceRecords": [{"Value": f"10 {mail_host}"}],
            },
        },
        {
            "Action": "UPSERT",
            "ResourceRecordSet": {
                "Name": base_domain,
                "Type": "TXT",
                "TTL": 300,
                "ResourceRecords": txt_values,
            },
        },
        {
            "Action": "UPSERT",
            "ResourceRecordSet": {
                "Name": f"_dmarc.{base_domain}",
                "Type": "TXT",
                "TTL": 300,
                "ResourceRecords": [{"Value": '"v=DMARC1; p=quarantine; pct=100"'}],
            },
        },
    ]
}
print(json.dumps(batch))
PYDNS

  # Upsert all email DNS records
  aws route53 change-resource-record-sets --hosted-zone-id "\$HOSTED_ZONE_ID" --change-batch file:///tmp/mail-dns-batch.json 2>/dev/null && echo "DNS records configured successfully" || echo "Warning: DNS record configuration failed (may need manual setup)"
  rm -f /tmp/mail-dns-batch.json

  # Autodiscovery SRV/TXT records (RFC 6764) so macOS "Internet Accounts" offers
  # Calendar (CalDAV) and Contacts (CardDAV) when an account is added, plus
  # IMAP/submission service discovery. CalDAV/CardDAV are served over TLS on 443.
  cat > /tmp/autodiscover-dns.json <<DNSEOF
{
  "Comment": "Autodiscovery SRV/TXT for CalDAV/CardDAV/IMAP",
  "Changes": [
    {"Action":"UPSERT","ResourceRecordSet":{"Name":"_caldavs._tcp.\$BASE_DOMAIN","Type":"SRV","TTL":3600,"ResourceRecords":[{"Value":"0 1 443 \$MAIL_HOSTNAME."}]}},
    {"Action":"UPSERT","ResourceRecordSet":{"Name":"_caldavs._tcp.\$BASE_DOMAIN","Type":"TXT","TTL":3600,"ResourceRecords":[{"Value":"\\"path=/.well-known/caldav\\""}]}},
    {"Action":"UPSERT","ResourceRecordSet":{"Name":"_carddavs._tcp.\$BASE_DOMAIN","Type":"SRV","TTL":3600,"ResourceRecords":[{"Value":"0 1 443 \$MAIL_HOSTNAME."}]}},
    {"Action":"UPSERT","ResourceRecordSet":{"Name":"_carddavs._tcp.\$BASE_DOMAIN","Type":"TXT","TTL":3600,"ResourceRecords":[{"Value":"\\"path=/.well-known/carddav\\""}]}},
    {"Action":"UPSERT","ResourceRecordSet":{"Name":"_imaps._tcp.\$BASE_DOMAIN","Type":"SRV","TTL":3600,"ResourceRecords":[{"Value":"0 1 993 \$MAIL_HOSTNAME."}]}},
    {"Action":"UPSERT","ResourceRecordSet":{"Name":"_submission._tcp.\$BASE_DOMAIN","Type":"SRV","TTL":3600,"ResourceRecords":[{"Value":"0 1 587 \$MAIL_HOSTNAME."}]}}
  ]
}
DNSEOF
  aws route53 change-resource-record-sets --hosted-zone-id \$HOSTED_ZONE_ID --change-batch file:///tmp/autodiscover-dns.json >/dev/null 2>&1 \\
    && echo "Autodiscovery SRV/TXT records configured" || echo "Warning: autodiscovery DNS records failed"

  # Request reverse DNS (rDNS) via SES for the EIP
  echo "Requesting reverse DNS for \$PUBLIC_IP -> \$MAIL_HOSTNAME..."
  # Note: AWS requires a support case for rDNS on EC2. SES handles it for SES-sent mail.
  # The user data script sets the SMTP_HOSTNAME which is used in EHLO/HELO
fi

# Create environment file
# Fetch optional Discord webhook URL from SSM Parameter Store instead of
# embedding plaintext secrets in EC2 UserData.
DISCORD_WEBHOOK=""
DISCORD_WEBHOOK=$(aws ssm get-parameter --with-decryption --name "/mail-server/${deploymentEnvironment}/discord-webhook-url" --query Parameter.Value --output text 2>/dev/null || true)
if [ -n "$DISCORD_WEBHOOK" ] && [[ ! "$DISCORD_WEBHOOK" =~ ^https://discord\.com/api/webhooks/[0-9]+/[a-zA-Z0-9_-]+$ ]]; then
  echo "Ignoring invalid Discord webhook URL from SSM" >&2
  DISCORD_WEBHOOK=""
fi

echo "Creating environment configuration..."
cat > ${cfg.paths.configDir}/mail.env << ENVEOF
# Mail Server Configuration
SMTP_HOST=0.0.0.0
SMTP_PORT=${cfg.server.port}
SMTP_HOSTNAME=\$MAIL_HOSTNAME

# TLS Configuration
SMTP_ENABLE_TLS=true
SMTP_TLS_CERT=\$TLS_CERT
SMTP_TLS_KEY=\$TLS_KEY

# Authentication
SMTP_ENABLE_AUTH=true
SMTP_DB_PATH=${cfg.paths.dataDir}/smtp.db

# Delivery
SMTP_DELIVERY_METHOD=\$DELIVERY_METHOD

# Logging
SMTP_ENABLE_JSON_LOGGING=true
SMTP_LOG_LEVEL=info

# Paths
SMTP_MAILBOX_PATH=${cfg.paths.mailDir}
SMTP_BACKUP_PATH=${cfg.paths.backupDir}

# Limits
SMTP_MAX_CONNECTIONS=${cfg.server.maxConnections}
SMTP_MAX_MESSAGE_SIZE=${cfg.server.maxMessageSize}
SMTP_MAX_RECIPIENTS=${cfg.server.maxRecipients}
SMTP_RATE_LIMIT_PER_IP=${cfg.server.rateLimitPerIp}
SMTP_RATE_LIMIT_PER_USER=${cfg.server.rateLimitPerUser}

# Discord Health Monitoring
DISCORD_WEBHOOK_URL=\$DISCORD_WEBHOOK
ENVEOF

chmod 640 ${cfg.paths.configDir}/mail.env
chown root:mail-server ${cfg.paths.configDir}/mail.env

# Create systemd service
echo "Creating systemd service..."
cat > /etc/systemd/system/mail.service << 'SVCEOF'
[Unit]
Description=Mail Server
After=network.target

[Service]
Type=simple
User=mail-server
Group=mail-server
WorkingDirectory=${cfg.paths.dataDir}
EnvironmentFile=${cfg.paths.configDir}/mail.env
ExecStart=${cfg.paths.installDir}/mail-server serve
Restart=always
RestartSec=10
StandardOutput=journal
StandardError=journal
SyslogIdentifier=mail

# Allow binding to privileged ports (25, 80, 143, etc.)
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE

# Security hardening
NoNewPrivileges=true
PrivateTmp=true
ProtectHome=true
ProtectSystem=strict
ReadWritePaths=${cfg.paths.dataDir} ${cfg.paths.logDir} ${cfg.paths.mailDir}

[Install]
WantedBy=multi-user.target
SVCEOF

# Configure fail2ban for mail server
echo "Configuring fail2ban..."
systemctl enable fail2ban
systemctl start fail2ban

# Open all mail + DAV ports in the host firewall. The base AMI enables firewalld
# with a restrictive default that omits 443; without 443 open, CalDAV/CardDAV is
# unreachable and macOS will not offer Calendar/Contacts when adding the account.
if systemctl is-active --quiet firewalld; then
  echo "Opening mail ports in firewalld..."
  for port in 25 80 110 143 443 465 587 993 995 ${cfg.ports.websocketSecure}; do
    firewall-cmd --permanent --add-port=$port/tcp >/dev/null 2>&1 || true
  done
  firewall-cmd --reload >/dev/null 2>&1 || true
fi

# Install the deploy swap helper in root-owned /usr/local/sbin so mail-server
# cannot modify it or the root-owned /opt/mail/mail-server binary.
cat > /usr/local/sbin/mail-deploy-swap.sh <<'SWAPEOF'
#!/bin/bash
set -uo pipefail
S3_BIN="s3://stacks-production-s3-email/deploy/mail-server"
BIN="/opt/mail/mail-server"
NEW="/opt/mail/mail-server-new"
OLD="/opt/mail/mail-server-old"
log() { echo "[deploy-swap] $*"; }
smoke() {
  systemctl is-active --quiet mail || return 1
  # Command substitution (not a bare pipe) so a SIGPIPE from head under
  # pipefail cannot turn a healthy server into a false smoke failure.
  local g
  g="$(printf '' | timeout 8 openssl s_client -connect localhost:993 -quiet 2>/dev/null | head -c 200 || true)"
  case "$g" in
    *OK*) return 0 ;;
    *) return 1 ;;
  esac
}
log "downloading new binary from S3"
aws s3 cp "$S3_BIN" "$NEW" || { log "download failed"; exit 1; }
chown root:root "$NEW"
chmod 0755 "$NEW"
log "stopping mail and swapping binary"
systemctl stop mail
cp -f "$BIN" "$OLD" 2>/dev/null || true
mv -f "$NEW" "$BIN"
chown root:root "$BIN"
chmod 0755 "$BIN"
systemctl start mail
sleep 3
if smoke; then
  log "smoke test passed; deploy ok"
  systemctl is-active mail
  exit 0
fi
log "SMOKE TEST FAILED; rolling back to previous binary"
systemctl stop mail
mv -f "$OLD" "$BIN"
chown root:root "$BIN"
chmod 0755 "$BIN"
systemctl start mail
sleep 3
if smoke; then log "rollback restored service"; else log "rollback FAILED; service down"; fi
exit 1
SWAPEOF
chown root:root /usr/local/sbin/mail-deploy-swap.sh
chmod 0755 /usr/local/sbin/mail-deploy-swap.sh

# Set up certbot auto-renewal with service restart.
# The mail server binds port 80 (for ACME HTTP-01 / ActiveSync), so the
# standalone authenticator cannot bind it during renewal. Stop mail in the
# pre-hook to free port 80 and restart it in the post-hook. certbot only runs
# these hooks when a certificate is actually due for renewal (~every 60 days),
# so this does not cause daily downtime. Re-fix key perms via deploy-hook so the
# mail-server user can read the freshly-rotated privkey.
echo "Configuring certbot renewal..."
cat > /etc/cron.d/certbot-renewal << 'CRONEOF'
SHELL=/bin/sh
PATH=/usr/local/bin:/usr/bin:/bin
0 3 * * * root certbot renew --quiet --pre-hook "systemctl stop mail" --post-hook "systemctl start mail" --deploy-hook "chmod 755 /etc/letsencrypt/live /etc/letsencrypt/archive && chgrp mail-server /etc/letsencrypt/archive/*/privkey*.pem 2>/dev/null && chmod 640 /etc/letsencrypt/archive/*/privkey*.pem 2>/dev/null" >> /var/log/certbot-renewal.log 2>&1
CRONEOF
chmod 644 /etc/cron.d/certbot-renewal

# certbot's RPM ships a systemd timer that would also try the standalone
# authenticator and fail on port 80 without our hooks. Disable it so only the
# hook-aware cron job above runs.
systemctl disable --now certbot-renew.timer 2>/dev/null || true

# Ensure the cron daemon is installed and running (Amazon Linux 2023 does not
# install cronie by default), otherwise the renewal job never fires.
if ! systemctl is-enabled crond >/dev/null 2>&1; then
  dnf install -y cronie || yum install -y cronie || true
fi
systemctl enable --now crond 2>/dev/null || true

# Set up log rotation (run as unprivileged mail-server user, never root)
echo "Configuring log rotation..."
cat > /etc/systemd/system/mail-logrotate.service << 'LOGEOF'
[Unit]
Description=Truncate mail server log

[Service]
Type=oneshot
User=mail-server
Group=mail-server
ExecStart=/bin/sh -c 'if [ -f ${cfg.paths.logDir}/smtp-server.log ]; then tmp=$(mktemp ${cfg.paths.logDir}/smtp-server.log.XXXXXX) && tail -n 10000 ${cfg.paths.logDir}/smtp-server.log > "$tmp" && mv -f "$tmp" ${cfg.paths.logDir}/smtp-server.log; fi'
LOGEOF

cat > /etc/systemd/system/mail-logrotate.timer << 'TIMEREOF'
[Unit]
Description=Weekly mail log rotation

[Timer]
OnCalendar=weekly
Persistent=true

[Install]
WantedBy=timers.target
TIMEREOF

systemctl daemon-reload
systemctl enable --now mail-logrotate.timer

# Enable and start mail server
echo "Starting mail server..."
systemctl enable mail
systemctl start mail

# Wait for service to start
sleep 5

# Check service status
systemctl status mail

echo "Mail server installation completed at $(date)"
echo "Instance ready for use!"
`
}

export default config
export { mailConfig }
