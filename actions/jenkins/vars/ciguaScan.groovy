// Jenkins shared-library step: Cigua shift-left scan (maturity plan 11.4).
//   @Library('cigua@v0.1.0-rc.1') _      // library pointing at this repo, libraryPath: actions/jenkins
//   ciguaScan(version: '0.1.0-rc.1', profile: '.cigua/profile.yaml')
// Load the library at the tag of the release you run: installerSha256 pins
// that release's install-cigua.sh, which is checked before it runs. The
// installer then checks the release against its checksum and cosign signature
// (the agent needs curl and cosign, and Python 3.10 or later for the pickle scanner).
def call(Map args = [:]) {
    def version = args.version ?: error('ciguaScan: version is required')
    def installerSha256 = args.installerSha256 ?: '8dd14e9503bf16b6346c93828173e185bcf88584831f67655dd53ec6f5d0ee58'
    def path = args.path ?: '.'
    withEnv(["CIGUA_VERSION=${version}", "CIGUA_INSTALLER_SHA256=${installerSha256}"]) {
        sh '''
            mkdir -p .cigua
            curl --fail --silent --show-error --location --proto =https --tlsv1.2 --retry 3 --output .cigua/install-cigua.sh "https://raw.githubusercontent.com/Ayege/Cigua/v${CIGUA_VERSION}/actions/install-cigua.sh"
            sum=$(sha256sum .cigua/install-cigua.sh || shasum -a 256 .cigua/install-cigua.sh)
            [ "${sum%% *}" = "${CIGUA_INSTALLER_SHA256:?}" ] || { echo "install-cigua.sh does not match the pinned SHA-256" >&2; exit 1; }
            sh .cigua/install-cigua.sh
        '''
    }
    def cmd = ['.cigua/bin/cigua', 'ci', path, '--sarif', 'cigua.sarif']
    if (args.profile) { cmd += ['--profile', args.profile] }
    if (args.plugins) { cmd += ['--plugins', args.plugins] }
    try {
        sh cmd.collect { "'" + it.replace("'", "'\\''") + "'" }.join(' ')
    } finally {
        archiveArtifacts artifacts: 'cigua.sarif', allowEmptyArchive: true
    }
}
