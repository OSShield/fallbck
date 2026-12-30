// Install and enroll instructions per platform, carried over from the old onboarding
// page (web/static/js/onboarding.js). Sections with alt are the "by hand" ways.

export interface Section {
	title: string;
	text?: string;
	code: string;
	alt?: boolean;
}

export const platforms = [
	['debian', 'Debian / Ubuntu', 'apt package, systemd'],
	['rhel', 'RHEL / Rocky / Alma', 'rpm package, systemd'],
	['alpine', 'Alpine Linux', 'apk package, OpenRC'],
	['windows', 'Windows', 'MSI or winget, VSS'],
	['docker', 'Docker container', 'compose, Docker socket'],
	['kubernetes', 'Kubernetes', 'Helm chart, in-cluster'],
	['proxmox', 'Proxmox VE node', 'apt package, as root'],
	['other', 'Other Linux', 'static binary']
] as const;

export type Platform = (typeof platforms)[number][0];

const releases = 'https://github.com/OSShield/fallbck/releases';
const raw = 'https://raw.githubusercontent.com/osshield/fallbck/main';
const caNote = 'Private or self-signed server certificate: ';

function repo(p: Platform) {
	const sudo = p === 'proxmox' ? '' : 'sudo ';
	if (p === 'rhel')
		return `sudo tee /etc/yum.repos.d/osshield-eu.repo <<'EOF'\n[osshield-eu]\nname=osshield.eu\nbaseurl=https://rpm.osshield.eu\nenabled=1\ngpgcheck=1\ngpgkey=https://rpm.osshield.eu/key\nEOF\nsudo rpm --import https://rpm.osshield.eu/key\nsudo yum install fallbck-agent`;
	if (p === 'alpine')
		return `apk update\napk add curl\ncd /etc/apk/keys && curl -JO https://alpine.osshield.eu/key\necho "https://alpine.osshield.eu/all" >> /etc/apk/repositories\napk update\napk add fallbck-agent`;
	return (
		`${sudo}apt-get update\n${sudo}apt-get -y install gnupg2 apt-transport-https curl\n\n${sudo}install -d -m 0755 /etc/apt/keyrings\n` +
		`curl -fsSL https://deb.osshield.eu/key | ${sudo}gpg --dearmor -o /etc/apt/keyrings/osshield-eu.gpg\n` +
		`echo "deb [signed-by=/etc/apt/keyrings/osshield-eu.gpg] https://deb.osshield.eu all main" | ${sudo}tee /etc/apt/sources.list.d/osshield-eu.list\n` +
		`${sudo}apt update\n${sudo}apt install fallbck-agent`
	);
}

const tools: Partial<Record<Platform, string>> = {
	debian: 'sudo apt install postgresql-client mariadb-client',
	proxmox: 'apt install postgresql-client mariadb-client',
	rhel: 'sudo yum install postgresql mariadb',
	alpine: 'apk add postgresql-client mariadb-client mongodb-tools',
	other: '# for example on Debian:\nsudo apt install postgresql-client mariadb-client'
};

/** What to run on the host; db adds the database client tools (SQL Server on Windows) */
export function install(p: Platform, db: boolean, url: string, token: string): Section[] {
	if (p === 'kubernetes')
		return [
			{
				title: 'Install the Helm chart',
				text: `Run this with a kubeconfig that is cluster-admin on the cluster. The agent enrolls as k8s-<clusterName> and keeps its identity in a Secret in the fallbck namespace; helm upgrade never touches it. ${caNote}add --set-file server.caCert=ca.pem, or --set server.insecureSkipVerify=true for testing only.`,
				code: `helm repo add osshield https://helm.osshield.eu\nhelm repo update\nhelm upgrade --install fallbck-k8s-agent osshield/fallbck-k8s-agent \\\n  --namespace fallbck --create-namespace \\\n  --set server.url=${url} \\\n  --set clusterName=my-cluster \\\n  --set enrollment.key=${token}`
			},
			{ title: 'Check it', code: 'kubectl -n fallbck get pods\nkubectl -n fallbck logs deploy/fallbck-k8s-agent', alt: true }
		];

	if (p === 'docker')
		return [
			db
				? {
						title: 'Run the agent as a container (tools flavour)',
						text: 'Save this as docker-compose.yml and start it with docker compose up -d. The tools image ships pg_dump, mariadb-dump and mongodump and backs up databases it can reach over the network. It enrolls on first start; remove the key afterwards.',
						code: `services:\n  fallbck-agent:\n    image: cr.osshield.eu/fallbck/agent:tools\n    container_name: fallbck-agent\n    restart: unless-stopped\n    environment:\n      FALLBCK_AGENT_HOSTNAME: \${HOSTNAME:-db-host}\n      FALLBCK_AGENT_SERVER_URL: ${url}\n      FALLBCK_AGENT_ENROLLMENT_KEY: ${token}\n      # credential profiles for jobs that leave the password blank:\n      # FALLBCK_AGENT_DB_PROFILE_MAIN_ENGINE: postgres\n      # FALLBCK_AGENT_DB_PROFILE_MAIN_USER: backup\n      # FALLBCK_AGENT_DB_PROFILE_MAIN_PASSWORD: secret\n    volumes:\n      - fallbck_agent_data:/var/lib/fallbck/agent\nvolumes:\n  fallbck_agent_data:`
					}
				: {
						title: 'Run the agent as a container',
						text: "Save this as docker-compose.yml on the Docker host and start it with docker compose up -d. It enrolls on first start and keeps its identity in the fallbck_agent_data volume; remove the key afterwards. Set FALLBCK_AGENT_HOSTNAME to the host's real name: it names the agent and its snapshot group. Without the /var/lib/docker/volumes mount, volumes are read through short-lived helper containers instead (slower, needs spool space).",
						code: `services:\n  fallbck-agent:\n    image: cr.osshield.eu/fallbck/agent:latest\n    container_name: fallbck-agent\n    user: "0:0"\n    restart: unless-stopped\n    environment:\n      FALLBCK_AGENT_HOSTNAME: \${HOSTNAME:-docker-host}\n      FALLBCK_AGENT_SERVER_URL: ${url}\n      FALLBCK_AGENT_ENROLLMENT_KEY: ${token}\n      FALLBCK_AGENT_DOCKER_VOLUME_ACCESS: auto\n    volumes:\n      - fallbck_agent_data:/var/lib/fallbck/agent\n      - /var/run/docker.sock:/var/run/docker.sock\n      - /var/lib/docker/volumes:/var/lib/docker/volumes:ro\n      - /etc/docker:/etc/docker:ro\n      # compose project directories, so their config files can be archived:\n      - /opt/compose:/opt/compose:ro\nvolumes:\n  fallbck_agent_data:`
					},
			{
				title: 'Check it',
				text: `${caNote}mount the CA bundle and set FALLBCK_AGENT_SERVER_CA to its path, or FALLBCK_AGENT_INSECURE_SKIP_VERIFY=true for testing only.`,
				code: 'docker compose logs -f fallbck-agent',
				alt: true
			}
		];

	if (p === 'windows')
		return [
			{
				title: 'Install and enroll from an elevated PowerShell',
				text: `Downloads the MSI from the latest release, installs the fallbck-agent service and enrolls it. ${caNote}add -CaCert C:\\path\\to\\ca.pem.`,
				code: `& ([scriptblock]::Create((iwr -useb ${url}/install-agent.ps1).Content)) -Token ${token}`
			},
			...(db
				? [
						{
							title: 'Give the agent access to SQL Server',
							text: 'The service runs as LocalSystem. For Windows authentication give NT AUTHORITY\\SYSTEM a login with backup rights, or use a SQL login on the job instead.',
							code: 'CREATE LOGIN [NT AUTHORITY\\SYSTEM] FROM WINDOWS;  -- usually exists already\nALTER SERVER ROLE [sysadmin] ADD MEMBER [NT AUTHORITY\\SYSTEM];  -- or db_backupoperator in every database'
						}
					]
				: []),
			{
				title: 'Or install with winget',
				text: 'Later upgrades: winget upgrade --source osshield OSShield.FallbckAgent.',
				code: `winget source add --name "osshield" --arg "https://win.osshield.eu" --type "Microsoft.Rest"\nwinget source update\nwinget install --source osshield OSShield.FallbckAgent --custom "SERVER_URL=${url} TOKEN=${token}"`,
				alt: true
			},
			{
				title: 'Or install the MSI by hand',
				text: `Download fallbck-agent_Windows_x86_64.msi from ${releases}/latest and run it; it asks for the server URL and enrollment key. Unattended:`,
				code: `msiexec /i fallbck-agent_Windows_x86_64.msi /qn /norestart SERVER_URL=${url} TOKEN=${token}`,
				alt: true
			}
		];

	// Linux
	const sudo = p === 'proxmox' || p === 'alpine' ? '' : 'sudo ';
	const s: Section[] =
		p === 'other'
			? [
					{
						title: 'Download the binary',
						text: `From ${releases}. The environment template and service units come from the repository.`,
						code: `ARCH=x86_64   # or arm64\ncurl -fsSL -o /tmp/fallbck-agent.tar.gz ${releases}/latest/download/fallbck_agent_Linux_\${ARCH}.tar.gz\nsudo tar -xzf /tmp/fallbck-agent.tar.gz -C /usr/local/bin fallbck-agent\n\nsudo mkdir -p /etc/fallbck /var/lib/fallbck/agent /var/log/fallbck\nsudo chmod 0700 /var/lib/fallbck/agent\nsudo curl -fsSL -o /etc/fallbck/agent.env ${raw}/deploy/packaging/agent.env\nsudo chmod 0600 /etc/fallbck/agent.env`
					},
					{
						title: 'Create the service',
						code: `# systemd\nsudo curl -fsSL -o /etc/systemd/system/fallbck-agent.service ${raw}/deploy/systemd/fallbck-agent.service\nsudo systemctl daemon-reload\n\n# OpenRC instead\nsudo curl -fsSL -o /etc/init.d/fallbck-agent ${raw}/deploy/openrc/fallbck-agent.initd\nsudo chmod 0755 /etc/init.d/fallbck-agent\nsudo curl -fsSL -o /etc/conf.d/fallbck-agent ${raw}/deploy/openrc/fallbck-agent.confd`
					}
				]
			: [{ title: p === 'proxmox' ? 'Add the package repository and install the agent, as root on the node' : 'Add the package repository and install the agent', code: repo(p) }];
	if (db)
		s.push({
			title: 'Install the client tools for the engines you back up',
			text: "The package doesn't ship them. pg_dump must be at least as new as the server; binary-log fetching also needs mysqlbinlog/mariadb-binlog; mongodump comes from mongodb-database-tools (MongoDB's own repository on Debian and RHEL).",
			code: tools[p]!
		});
	s.push({
		title: 'Enroll the agent and start the service',
		text: `${caNote}enroll by hand with --ca-cert <pem bundle>.`,
		code: `curl -sSL ${url}/install-agent.sh | ${sudo}sh -s -- \\\n  --server ${url} \\\n  --token ${token}` + (db ? ' \\\n  --type database' : '')
	});
	const start = p === 'alpine' ? 'rc-update add fallbck-agent default && rc-service fallbck-agent start' : `${sudo}systemctl enable --now fallbck-agent`;
	s.push({
		title: 'Or enroll by hand',
		text: `Logs: ${p === 'alpine' ? '/var/log/fallbck/agent.log' : 'journalctl -u fallbck-agent'}.`,
		code: `${sudo}fallbck-agent enroll --server ${url} --token ${token}\n${db ? 'fallbck-agent tools\n' : ''}${start}`,
		alt: true
	});
	return s;
}
