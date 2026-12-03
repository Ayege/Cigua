// Jenkins shared-library step: Cigua shift-left scan (maturity plan 11.4).
//   @Library('cigua@v0.2.0') _      // library pointing at this repo, libraryPath: actions/jenkins
//   ciguaScan(version: '0.2.0', profile: '.cigua/profile.yaml')
def call(Map args = [:]) {
    def version = args.version ?: error('ciguaScan: version is required')
    def path = args.path ?: '.'
    withEnv(["CIGUA_VERSION=${version}"]) {
        sh 'curl -fsSL "https://raw.githubusercontent.com/Ayege/Cigua/v${CIGUA_VERSION}/actions/install-cigua.sh" | sh'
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
