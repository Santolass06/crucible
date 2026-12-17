use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::AppError;

pub const LAB_SCHEMA: &str = "crucible.lab/v1";
pub const CATALOG_SCHEMA: &str = "crucible.lab-catalog/v1";
pub const SUBNET_POOL: &str = "10.42.0.0/16";
pub const LAB_TRACKS: &[&str] = &[
    "Web & API",
    "Memory & Binary",
    "Systems & Kernel",
    "Crypto & Identity",
    "Network & Infrastructure",
    "Wireless & Hardware",
    "Cloud, Container & CI/CD",
    "AI/LLM & Agentic",
    "Detection & Response",
    "Foundations",
];

#[derive(Debug, Clone, Copy)]
pub struct EmbeddedFile {
    pub name: &'static str,
    pub content: &'static str,
}

#[derive(Debug, Clone, Copy)]
pub struct EmbeddedLab {
    pub id: &'static str,
    pub manifest: &'static str,
    pub readme: &'static str,
    pub patch: &'static str,
    pub detect: &'static str,
    pub expected: &'static str,
    pub exploit: &'static str,
    pub target_files: &'static [EmbeddedFile],
}

pub static LABS: &[EmbeddedLab] = &[
    EmbeddedLab {
        id: "auth-idor",
        manifest: include_str!("../../content/lab/auth-idor/lab.json"),
        readme: include_str!("../../content/lab/auth-idor/README.md"),
        patch: include_str!("../../content/lab/auth-idor/patch.md"),
        detect: include_str!("../../content/lab/auth-idor/detect.md"),
        expected: include_str!("../../content/lab/auth-idor/expected.json"),
        exploit: include_str!("../../content/lab/auth-idor/exploit/exploit.py"),
        target_files: &[
            EmbeddedFile {
                name: "Containerfile",
                content: include_str!("../../content/lab/auth-idor/target/Containerfile"),
            },
            EmbeddedFile {
                name: "app.py",
                content: include_str!("../../content/lab/auth-idor/target/app.py"),
            },
        ],
    },
    EmbeddedLab {
        id: "csrf",
        manifest: include_str!("../../content/lab/csrf/lab.json"),
        readme: include_str!("../../content/lab/csrf/README.md"),
        patch: include_str!("../../content/lab/csrf/patch.md"),
        detect: include_str!("../../content/lab/csrf/detect.md"),
        expected: include_str!("../../content/lab/csrf/expected.json"),
        exploit: include_str!("../../content/lab/csrf/exploit/exploit.py"),
        target_files: &[
            EmbeddedFile {
                name: "Containerfile",
                content: include_str!("../../content/lab/csrf/target/Containerfile"),
            },
            EmbeddedFile {
                name: "app.py",
                content: include_str!("../../content/lab/csrf/target/app.py"),
            },
        ],
    },
    EmbeddedLab {
        id: "deserialization",
        manifest: include_str!("../../content/lab/deserialization/lab.json"),
        readme: include_str!("../../content/lab/deserialization/README.md"),
        patch: include_str!("../../content/lab/deserialization/patch.md"),
        detect: include_str!("../../content/lab/deserialization/detect.md"),
        expected: include_str!("../../content/lab/deserialization/expected.json"),
        exploit: include_str!("../../content/lab/deserialization/exploit/exploit.py"),
        target_files: &[
            EmbeddedFile {
                name: "Containerfile",
                content: include_str!("../../content/lab/deserialization/target/Containerfile"),
            },
            EmbeddedFile {
                name: "app.py",
                content: include_str!("../../content/lab/deserialization/target/app.py"),
            },
        ],
    },
    EmbeddedLab {
        id: "dom-xss",
        manifest: include_str!("../../content/lab/dom-xss/lab.json"),
        readme: include_str!("../../content/lab/dom-xss/README.md"),
        patch: include_str!("../../content/lab/dom-xss/patch.md"),
        detect: include_str!("../../content/lab/dom-xss/detect.md"),
        expected: include_str!("../../content/lab/dom-xss/expected.json"),
        exploit: include_str!("../../content/lab/dom-xss/exploit/exploit.py"),
        target_files: &[
            EmbeddedFile {
                name: "Containerfile",
                content: include_str!("../../content/lab/dom-xss/target/Containerfile"),
            },
            EmbeddedFile {
                name: "app.py",
                content: include_str!("../../content/lab/dom-xss/target/app.py"),
            },
        ],
    },
    EmbeddedLab {
        id: "erlang-ssh",
        manifest: include_str!("../../content/lab/erlang-ssh/lab.json"),
        readme: include_str!("../../content/lab/erlang-ssh/README.md"),
        patch: include_str!("../../content/lab/erlang-ssh/patch.md"),
        detect: include_str!("../../content/lab/erlang-ssh/detect.md"),
        expected: include_str!("../../content/lab/erlang-ssh/expected.json"),
        exploit: include_str!("../../content/lab/erlang-ssh/exploit/exploit.py"),
        target_files: &[
            EmbeddedFile {
                name: "Containerfile",
                content: include_str!("../../content/lab/erlang-ssh/target/Containerfile"),
            },
            EmbeddedFile {
                name: "app.ex",
                content: include_str!("../../content/lab/erlang-ssh/target/app.ex"),
            },
        ],
    },
    EmbeddedLab {
        id: "gitlab-file-read",
        manifest: include_str!("../../content/lab/gitlab-file-read/lab.json"),
        readme: include_str!("../../content/lab/gitlab-file-read/README.md"),
        patch: include_str!("../../content/lab/gitlab-file-read/patch.md"),
        detect: include_str!("../../content/lab/gitlab-file-read/detect.md"),
        expected: include_str!("../../content/lab/gitlab-file-read/expected.json"),
        exploit: include_str!("../../content/lab/gitlab-file-read/exploit/exploit.py"),
        target_files: &[EmbeddedFile {
            name: "Containerfile",
            content: include_str!("../../content/lab/gitlab-file-read/target/Containerfile"),
        }],
    },
    EmbeddedLab {
        id: "heartbleed",
        manifest: include_str!("../../content/lab/heartbleed/lab.json"),
        readme: include_str!("../../content/lab/heartbleed/README.md"),
        patch: include_str!("../../content/lab/heartbleed/patch.md"),
        detect: include_str!("../../content/lab/heartbleed/detect.md"),
        expected: include_str!("../../content/lab/heartbleed/expected.json"),
        exploit: include_str!("../../content/lab/heartbleed/exploit/exploit.py"),
        target_files: &[EmbeddedFile {
            name: "Containerfile",
            content: include_str!("../../content/lab/heartbleed/target/Containerfile"),
        }],
    },
    EmbeddedLab {
        id: "jenkins-cli-file-read",
        manifest: include_str!("../../content/lab/jenkins-cli-file-read/lab.json"),
        readme: include_str!("../../content/lab/jenkins-cli-file-read/README.md"),
        patch: include_str!("../../content/lab/jenkins-cli-file-read/patch.md"),
        detect: include_str!("../../content/lab/jenkins-cli-file-read/detect.md"),
        expected: include_str!("../../content/lab/jenkins-cli-file-read/expected.json"),
        exploit: include_str!("../../content/lab/jenkins-cli-file-read/exploit/exploit.py"),
        target_files: &[EmbeddedFile {
            name: "Containerfile",
            content: include_str!("../../content/lab/jenkins-cli-file-read/target/Containerfile"),
        }],
    },
    EmbeddedLab {
        id: "log4shell",
        manifest: include_str!("../../content/lab/log4shell/lab.json"),
        readme: include_str!("../../content/lab/log4shell/README.md"),
        patch: include_str!("../../content/lab/log4shell/patch.md"),
        detect: include_str!("../../content/lab/log4shell/detect.md"),
        expected: include_str!("../../content/lab/log4shell/expected.json"),
        exploit: include_str!("../../content/lab/log4shell/exploit/exploit.py"),
        target_files: &[EmbeddedFile {
            name: "Containerfile",
            content: include_str!("../../content/lab/log4shell/target/Containerfile"),
        }],
    },
    EmbeddedLab {
        id: "nextjs-middleware",
        manifest: include_str!("../../content/lab/nextjs-middleware/lab.json"),
        readme: include_str!("../../content/lab/nextjs-middleware/README.md"),
        patch: include_str!("../../content/lab/nextjs-middleware/patch.md"),
        detect: include_str!("../../content/lab/nextjs-middleware/detect.md"),
        expected: include_str!("../../content/lab/nextjs-middleware/expected.json"),
        exploit: include_str!("../../content/lab/nextjs-middleware/exploit/exploit.py"),
        target_files: &[
            EmbeddedFile {
                name: "Containerfile",
                content: include_str!("../../content/lab/nextjs-middleware/target/Containerfile"),
            },
            EmbeddedFile {
                name: "middleware.js",
                content: include_str!("../../content/lab/nextjs-middleware/target/middleware.js"),
            },
            EmbeddedFile {
                name: "next.config.mjs",
                content: include_str!("../../content/lab/nextjs-middleware/target/next.config.mjs"),
            },
            EmbeddedFile {
                name: "package.json",
                content: include_str!("../../content/lab/nextjs-middleware/target/package.json"),
            },
            EmbeddedFile {
                name: "pages/admin.js",
                content: include_str!("../../content/lab/nextjs-middleware/target/pages/admin.js"),
            },
            EmbeddedFile {
                name: "pages/index.js",
                content: include_str!("../../content/lab/nextjs-middleware/target/pages/index.js"),
            },
            EmbeddedFile {
                name: "pages/login.js",
                content: include_str!("../../content/lab/nextjs-middleware/target/pages/login.js"),
            },
        ],
    },
    EmbeddedLab {
        id: "ofbiz-auth-bypass",
        manifest: include_str!("../../content/lab/ofbiz-auth-bypass/lab.json"),
        readme: include_str!("../../content/lab/ofbiz-auth-bypass/README.md"),
        patch: include_str!("../../content/lab/ofbiz-auth-bypass/patch.md"),
        detect: include_str!("../../content/lab/ofbiz-auth-bypass/detect.md"),
        expected: include_str!("../../content/lab/ofbiz-auth-bypass/expected.json"),
        exploit: include_str!("../../content/lab/ofbiz-auth-bypass/exploit/exploit.py"),
        target_files: &[EmbeddedFile {
            name: "Containerfile",
            content: include_str!("../../content/lab/ofbiz-auth-bypass/target/Containerfile"),
        }],
    },
    EmbeddedLab {
        id: "php2shell",
        manifest: include_str!("../../content/lab/php2shell/lab.json"),
        readme: include_str!("../../content/lab/php2shell/README.md"),
        patch: include_str!("../../content/lab/php2shell/patch.md"),
        detect: include_str!("../../content/lab/php2shell/detect.md"),
        expected: include_str!("../../content/lab/php2shell/expected.json"),
        exploit: include_str!("../../content/lab/php2shell/exploit/exploit.py"),
        target_files: &[EmbeddedFile {
            name: "Containerfile",
            content: include_str!("../../content/lab/php2shell/target/Containerfile"),
        }],
    },
    EmbeddedLab {
        id: "react2shell",
        manifest: include_str!("../../content/lab/react2shell/lab.json"),
        readme: include_str!("../../content/lab/react2shell/README.md"),
        patch: include_str!("../../content/lab/react2shell/patch.md"),
        detect: include_str!("../../content/lab/react2shell/detect.md"),
        expected: include_str!("../../content/lab/react2shell/expected.json"),
        exploit: include_str!("../../content/lab/react2shell/exploit/exploit.py"),
        target_files: &[EmbeddedFile {
            name: "Containerfile",
            content: include_str!("../../content/lab/react2shell/target/Containerfile"),
        }],
    },
    EmbeddedLab {
        id: "reflected-xss",
        manifest: include_str!("../../content/lab/reflected-xss/lab.json"),
        readme: include_str!("../../content/lab/reflected-xss/README.md"),
        patch: include_str!("../../content/lab/reflected-xss/patch.md"),
        detect: include_str!("../../content/lab/reflected-xss/detect.md"),
        expected: include_str!("../../content/lab/reflected-xss/expected.json"),
        exploit: include_str!("../../content/lab/reflected-xss/exploit/exploit.py"),
        target_files: &[
            EmbeddedFile {
                name: "Containerfile",
                content: include_str!("../../content/lab/reflected-xss/target/Containerfile"),
            },
            EmbeddedFile {
                name: "app.py",
                content: include_str!("../../content/lab/reflected-xss/target/app.py"),
            },
        ],
    },
    EmbeddedLab {
        id: "sambacry",
        manifest: include_str!("../../content/lab/sambacry/lab.json"),
        readme: include_str!("../../content/lab/sambacry/README.md"),
        patch: include_str!("../../content/lab/sambacry/patch.md"),
        detect: include_str!("../../content/lab/sambacry/detect.md"),
        expected: include_str!("../../content/lab/sambacry/expected.json"),
        exploit: include_str!("../../content/lab/sambacry/exploit/exploit.py"),
        target_files: &[EmbeddedFile {
            name: "Containerfile",
            content: include_str!("../../content/lab/sambacry/target/Containerfile"),
        }],
    },
    EmbeddedLab {
        id: "shellshock",
        manifest: include_str!("../../content/lab/shellshock/lab.json"),
        readme: include_str!("../../content/lab/shellshock/README.md"),
        patch: include_str!("../../content/lab/shellshock/patch.md"),
        detect: include_str!("../../content/lab/shellshock/detect.md"),
        expected: include_str!("../../content/lab/shellshock/expected.json"),
        exploit: include_str!("../../content/lab/shellshock/exploit/exploit.py"),
        target_files: &[EmbeddedFile {
            name: "Containerfile",
            content: include_str!("../../content/lab/shellshock/target/Containerfile"),
        }],
    },
    EmbeddedLab {
        id: "spring4shell",
        manifest: include_str!("../../content/lab/spring4shell/lab.json"),
        readme: include_str!("../../content/lab/spring4shell/README.md"),
        patch: include_str!("../../content/lab/spring4shell/patch.md"),
        detect: include_str!("../../content/lab/spring4shell/detect.md"),
        expected: include_str!("../../content/lab/spring4shell/expected.json"),
        exploit: include_str!("../../content/lab/spring4shell/exploit/exploit.py"),
        target_files: &[EmbeddedFile {
            name: "Containerfile",
            content: include_str!("../../content/lab/spring4shell/target/Containerfile"),
        }],
    },
    EmbeddedLab {
        id: "sql-injection",
        manifest: include_str!("../../content/lab/sql-injection/lab.json"),
        readme: include_str!("../../content/lab/sql-injection/README.md"),
        patch: include_str!("../../content/lab/sql-injection/patch.md"),
        detect: include_str!("../../content/lab/sql-injection/detect.md"),
        expected: include_str!("../../content/lab/sql-injection/expected.json"),
        exploit: include_str!("../../content/lab/sql-injection/exploit/exploit.py"),
        target_files: &[
            EmbeddedFile {
                name: "Containerfile",
                content: include_str!("../../content/lab/sql-injection/target/Containerfile"),
            },
            EmbeddedFile {
                name: "app.py",
                content: include_str!("../../content/lab/sql-injection/target/app.py"),
            },
        ],
    },
    EmbeddedLab {
        id: "ssrf",
        manifest: include_str!("../../content/lab/ssrf/lab.json"),
        readme: include_str!("../../content/lab/ssrf/README.md"),
        patch: include_str!("../../content/lab/ssrf/patch.md"),
        detect: include_str!("../../content/lab/ssrf/detect.md"),
        expected: include_str!("../../content/lab/ssrf/expected.json"),
        exploit: include_str!("../../content/lab/ssrf/exploit/exploit.py"),
        target_files: &[
            EmbeddedFile {
                name: "Containerfile",
                content: include_str!("../../content/lab/ssrf/target/Containerfile"),
            },
            EmbeddedFile {
                name: "app.py",
                content: include_str!("../../content/lab/ssrf/target/app.py"),
            },
        ],
    },
    EmbeddedLab {
        id: "stack-overflow",
        manifest: include_str!("../../content/lab/stack-overflow/lab.json"),
        readme: include_str!("../../content/lab/stack-overflow/README.md"),
        patch: include_str!("../../content/lab/stack-overflow/patch.md"),
        detect: include_str!("../../content/lab/stack-overflow/detect.md"),
        expected: include_str!("../../content/lab/stack-overflow/expected.json"),
        exploit: include_str!("../../content/lab/stack-overflow/exploit/exploit.py"),
        target_files: &[
            EmbeddedFile {
                name: "Containerfile",
                content: include_str!("../../content/lab/stack-overflow/target/Containerfile"),
            },
            EmbeddedFile {
                name: "server.c",
                content: include_str!("../../content/lab/stack-overflow/target/server.c"),
            },
        ],
    },
    EmbeddedLab {
        id: "stored-xss",
        manifest: include_str!("../../content/lab/stored-xss/lab.json"),
        readme: include_str!("../../content/lab/stored-xss/README.md"),
        patch: include_str!("../../content/lab/stored-xss/patch.md"),
        detect: include_str!("../../content/lab/stored-xss/detect.md"),
        expected: include_str!("../../content/lab/stored-xss/expected.json"),
        exploit: include_str!("../../content/lab/stored-xss/exploit/exploit.py"),
        target_files: &[
            EmbeddedFile {
                name: "Containerfile",
                content: include_str!("../../content/lab/stored-xss/target/Containerfile"),
            },
            EmbeddedFile {
                name: "app.py",
                content: include_str!("../../content/lab/stored-xss/target/app.py"),
            },
        ],
    },
    EmbeddedLab {
        id: "struts2-s2-045",
        manifest: include_str!("../../content/lab/struts2-s2-045/lab.json"),
        readme: include_str!("../../content/lab/struts2-s2-045/README.md"),
        patch: include_str!("../../content/lab/struts2-s2-045/patch.md"),
        detect: include_str!("../../content/lab/struts2-s2-045/detect.md"),
        expected: include_str!("../../content/lab/struts2-s2-045/expected.json"),
        exploit: include_str!("../../content/lab/struts2-s2-045/exploit/exploit.py"),
        target_files: &[EmbeddedFile {
            name: "Containerfile",
            content: include_str!("../../content/lab/struts2-s2-045/target/Containerfile"),
        }],
    },
    EmbeddedLab {
        id: "teamcity-bypass",
        manifest: include_str!("../../content/lab/teamcity-bypass/lab.json"),
        readme: include_str!("../../content/lab/teamcity-bypass/README.md"),
        patch: include_str!("../../content/lab/teamcity-bypass/patch.md"),
        detect: include_str!("../../content/lab/teamcity-bypass/detect.md"),
        expected: include_str!("../../content/lab/teamcity-bypass/expected.json"),
        exploit: include_str!("../../content/lab/teamcity-bypass/exploit/exploit.py"),
        target_files: &[EmbeddedFile {
            name: "Containerfile",
            content: include_str!("../../content/lab/teamcity-bypass/target/Containerfile"),
        }],
    },
    EmbeddedLab {
        id: "tomcat-partial-put",
        manifest: include_str!("../../content/lab/tomcat-partial-put/lab.json"),
        readme: include_str!("../../content/lab/tomcat-partial-put/README.md"),
        patch: include_str!("../../content/lab/tomcat-partial-put/patch.md"),
        detect: include_str!("../../content/lab/tomcat-partial-put/detect.md"),
        expected: include_str!("../../content/lab/tomcat-partial-put/expected.json"),
        exploit: include_str!("../../content/lab/tomcat-partial-put/exploit/exploit.py"),
        target_files: &[
            EmbeddedFile {
                name: "Containerfile",
                content: include_str!("../../content/lab/tomcat-partial-put/target/Containerfile"),
            },
            EmbeddedFile {
                name: "context.xml",
                content: include_str!("../../content/lab/tomcat-partial-put/target/context.xml"),
            },
            EmbeddedFile {
                name: "web.xml",
                content: include_str!("../../content/lab/tomcat-partial-put/target/web.xml"),
            },
        ],
    },
    EmbeddedLab {
        id: "tomcat-tribes",
        manifest: include_str!("../../content/lab/tomcat-tribes/lab.json"),
        readme: include_str!("../../content/lab/tomcat-tribes/README.md"),
        patch: include_str!("../../content/lab/tomcat-tribes/patch.md"),
        detect: include_str!("../../content/lab/tomcat-tribes/detect.md"),
        expected: include_str!("../../content/lab/tomcat-tribes/expected.json"),
        exploit: include_str!("../../content/lab/tomcat-tribes/exploit/exploit.py"),
        target_files: &[
            EmbeddedFile {
                name: "Containerfile",
                content: include_str!("../../content/lab/tomcat-tribes/target/Containerfile"),
            },
            EmbeddedFile {
                name: "server.xml",
                content: include_str!("../../content/lab/tomcat-tribes/target/server.xml"),
            },
        ],
    },
    EmbeddedLab {
        id: "vite-browser-external",
        manifest: include_str!("../../content/lab/vite-browser-external/lab.json"),
        readme: include_str!("../../content/lab/vite-browser-external/README.md"),
        patch: include_str!("../../content/lab/vite-browser-external/patch.md"),
        detect: include_str!("../../content/lab/vite-browser-external/detect.md"),
        expected: include_str!("../../content/lab/vite-browser-external/expected.json"),
        exploit: include_str!("../../content/lab/vite-browser-external/exploit/exploit.py"),
        target_files: &[
            EmbeddedFile {
                name: "Containerfile",
                content: include_str!(
                    "../../content/lab/vite-browser-external/target/Containerfile"
                ),
            },
            EmbeddedFile {
                name: "index.html",
                content: include_str!("../../content/lab/vite-browser-external/target/index.html"),
            },
            EmbeddedFile {
                name: "package.json",
                content: include_str!(
                    "../../content/lab/vite-browser-external/target/package.json"
                ),
            },
        ],
    },
    EmbeddedLab {
        id: "vsftpd-backdoor",
        manifest: include_str!("../../content/lab/vsftpd-backdoor/lab.json"),
        readme: include_str!("../../content/lab/vsftpd-backdoor/README.md"),
        patch: include_str!("../../content/lab/vsftpd-backdoor/patch.md"),
        detect: include_str!("../../content/lab/vsftpd-backdoor/detect.md"),
        expected: include_str!("../../content/lab/vsftpd-backdoor/expected.json"),
        exploit: include_str!("../../content/lab/vsftpd-backdoor/exploit/exploit.py"),
        target_files: &[
            EmbeddedFile {
                name: "Containerfile",
                content: include_str!("../../content/lab/vsftpd-backdoor/target/Containerfile"),
            },
            EmbeddedFile {
                name: "vsftpd.conf",
                content: include_str!("../../content/lab/vsftpd-backdoor/target/vsftpd.conf"),
            },
        ],
    },
    EmbeddedLab {
        id: "weblogic-console",
        manifest: include_str!("../../content/lab/weblogic-console/lab.json"),
        readme: include_str!("../../content/lab/weblogic-console/README.md"),
        patch: include_str!("../../content/lab/weblogic-console/patch.md"),
        detect: include_str!("../../content/lab/weblogic-console/detect.md"),
        expected: include_str!("../../content/lab/weblogic-console/expected.json"),
        exploit: include_str!("../../content/lab/weblogic-console/exploit/exploit.py"),
        target_files: &[EmbeddedFile {
            name: "Containerfile",
            content: include_str!("../../content/lab/weblogic-console/target/Containerfile"),
        }],
    },
    EmbeddedLab {
        id: "wordpress-wp2shell",
        manifest: include_str!("../../content/lab/wordpress-wp2shell/lab.json"),
        readme: include_str!("../../content/lab/wordpress-wp2shell/README.md"),
        patch: include_str!("../../content/lab/wordpress-wp2shell/patch.md"),
        detect: include_str!("../../content/lab/wordpress-wp2shell/detect.md"),
        expected: include_str!("../../content/lab/wordpress-wp2shell/expected.json"),
        exploit: include_str!("../../content/lab/wordpress-wp2shell/exploit/exploit.py"),
        target_files: &[
            EmbeddedFile {
                name: "Containerfile",
                content: include_str!("../../content/lab/wordpress-wp2shell/target/Containerfile"),
            },
            EmbeddedFile {
                name: "start.sh",
                content: include_str!("../../content/lab/wordpress-wp2shell/target/start.sh"),
            },
            EmbeddedFile {
                name: "wp-config.php",
                content: include_str!("../../content/lab/wordpress-wp2shell/target/wp-config.php"),
            },
        ],
    },
];

pub static CATALOG: &str = include_str!("../../content/lab/catalog.json");

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LabManifest {
    pub schema: String,
    pub id: String,
    pub title: String,
    pub concept_id: String,
    pub track: String,
    pub tier: String,
    pub catalog_tier: u8,
    pub difficulty: String,
    pub effort: String,
    pub time_minutes: u32,
    pub recommended: bool,
    pub prerequisites: Vec<String>,
    pub cves: Vec<String>,
    pub cvss: Option<f64>,
    pub kev: bool,
    pub category: String,
    pub summary: String,
    pub destructive: String,
    pub crash_expected: bool,
    pub warning: Option<String>,
    pub blast_radius: String,
    pub license_policy: String,
    pub licenses: LabLicenses,
    #[serde(default)]
    pub requires: LabRequires,
    pub tests: Vec<String>,
    pub target: LabTargetSpec,
    pub network: LabNetworkSpec,
    pub limits: LabLimitsSpec,
    pub attacker: LabAttackerSpec,
    pub reset: LabResetSpec,
    pub content: LabContentSpec,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase", deny_unknown_fields, default)]
pub struct LabRequires {
    pub user_supplied_media: bool,
    pub license_notice: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LabLicenses {
    pub target: String,
    pub exploit: String,
    pub redistributable: bool,
    pub notes: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LabTargetSpec {
    #[serde(rename = "type")]
    pub target_type: String,
    pub runtime: String,
    pub arch: Vec<String>,
    pub kind: String,
    pub image: Option<String>,
    pub patched_image: Option<String>,
    pub patched_recipe: Option<String>,
    pub base_image: Option<String>,
    #[serde(default)]
    pub patched_base_image: Option<String>,
    pub containerfile: String,
    pub build_args: Option<BTreeMap<String, String>>,
    pub patched_build_args: Option<BTreeMap<String, String>>,
    pub container_port: u16,
    pub health: LabHealthSpec,
    pub shell: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LabHealthSpec {
    #[serde(rename = "type")]
    pub health_type: String,
    pub path: String,
    pub expect_status: u16,
    pub timeout_sec: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LabNetworkSpec {
    pub internal: bool,
    pub egress: String,
    pub publish: String,
    pub dns: bool,
    pub subnet_pool: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LabLimitsSpec {
    pub cpus: f64,
    pub min_cpus: f64,
    pub memory_mb: u32,
    pub min_memory_mb: u32,
    pub memory_swap_mb: u32,
    pub pids: u32,
    pub nofile: u32,
    pub disk_mb: u32,
    pub runtime_max_sec: u64,
    pub stop_timeout_sec: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LabAttackerSpec {
    pub image: String,
    pub command: Vec<String>,
    pub cpus: f64,
    pub memory_mb: u32,
    pub pids: u32,
    pub timeout_sec: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LabResetSpec {
    pub strategy: String,
    pub wipe_volumes: bool,
    pub verify: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LabContentSpec {
    pub briefing: String,
    pub walkthrough: String,
    pub exploit: String,
    pub patch: String,
    pub detect: String,
    pub expected: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LabExpected {
    pub vulnerable: LabExpectedVulnerable,
    pub patched: LabExpectedPatched,
    pub reset: LabExpectedReset,
    pub limits: LabExpectedLimits,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LabExpectedVulnerable {
    pub marker: String,
    pub max_attempts: u32,
    pub timeout_sec: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LabExpectedPatched {
    pub marker_absent: bool,
    pub target_healthy: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LabExpectedReset {
    pub ports_closed: bool,
    pub containers_gone: bool,
    pub network_gone: bool,
    pub volumes_gone: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LabExpectedLimits {
    pub memory_mb: u32,
    pub pids: u32,
    pub host_load_max: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LabCatalogFile {
    pub schema: String,
    pub paths: Vec<LabPath>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LabPath {
    pub id: String,
    pub name: String,
    pub track: String,
    pub description: String,
    pub labs: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LabFile {
    pub name: String,
    pub content: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LabContent {
    pub manifest: LabManifest,
    pub expected: LabExpected,
    pub readme: String,
    pub patch: String,
    pub detect: String,
    pub exploit: String,
    pub target_files: Vec<LabFile>,
    pub files: Vec<LabFile>,
    pub source: String,
    pub version: Option<String>,
    pub author: Option<String>,
    pub signature_status: Option<String>,
}

fn invalid(message: impl Into<String>) -> AppError {
    AppError::invalid(message)
}

fn is_slug(value: &str) -> bool {
    let mut chars = value.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        return false;
    }
    value.len() >= 2
        && value.len() <= 40
        && chars.all(|character| {
            character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-'
        })
}

fn is_printable(value: &str) -> bool {
    !value.is_empty() && value.chars().all(|character| !character.is_control())
}

fn is_hex_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .chars()
            .all(|character| character.is_ascii_digit() || ('a'..='f').contains(&character))
}

pub fn pinned_digest(reference: &str) -> Option<String> {
    if reference.is_empty()
        || reference.len() > 512
        || reference
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
        || reference.starts_with('-')
    {
        return None;
    }
    let (name, digest) = reference.rsplit_once('@')?;
    if name.is_empty() || name.contains('@') {
        return None;
    }
    let hex = digest.strip_prefix("sha256:")?;
    if !is_hex_digest(hex) {
        return None;
    }
    Some(digest.to_string())
}

pub fn validate_target_file_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 128 || name.contains('\\') || name.contains('\0') {
        return false;
    }
    let components: Vec<&str> = name.split('/').collect();
    if components.is_empty() || components.len() > 8 {
        return false;
    }
    components.iter().all(|component| {
        !component.is_empty()
            && component.len() <= 64
            && *component != "."
            && *component != ".."
            && component.chars().all(|character| {
                character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
            })
    })
}

fn file_map(files: &[LabFile]) -> BTreeMap<&str, &str> {
    files
        .iter()
        .map(|file| (file.name.as_str(), file.content.as_str()))
        .collect()
}

pub fn validate_lab_files(
    manifest: &LabManifest,
    expected: &LabExpected,
    files: &[LabFile],
    expected_id: &str,
) -> Result<(), AppError> {
    let mut seen = BTreeMap::new();
    for file in files {
        let allowed = matches!(
            file.name.as_str(),
            "lab.json"
                | "README.md"
                | "patch.md"
                | "detect.md"
                | "expected.json"
                | "exploit/exploit.py"
        ) || file
            .name
            .strip_prefix("target/")
            .is_some_and(validate_target_file_name);
        if !allowed {
            return Err(invalid(format!(
                "lab {}: unsafe file name {}",
                expected_id, file.name
            )));
        }
        if seen
            .insert(file.name.as_str(), file.content.as_str())
            .is_some()
        {
            return Err(invalid(format!(
                "lab {}: duplicate file {}",
                expected_id, file.name
            )));
        }
    }
    let map = file_map(files);
    let get = |name: &str| map.get(name).copied().unwrap_or("");
    let label = format!("lab {}", expected_id);
    if manifest.schema != LAB_SCHEMA {
        return Err(invalid(format!("{label}: schema must be {LAB_SCHEMA}")));
    }
    if !is_slug(&manifest.id) || manifest.id != expected_id {
        return Err(invalid(format!("{label}: id must match the lab slug")));
    }
    for (name, value, limit) in [
        ("title", manifest.title.as_str(), 160),
        ("conceptId", manifest.concept_id.as_str(), 80),
        ("summary", manifest.summary.as_str(), 400),
        ("blastRadius", manifest.blast_radius.as_str(), 300),
    ] {
        if !is_printable(value) || value.len() > limit {
            return Err(invalid(format!(
                "{label}: {name} must be 1..{limit} printable characters"
            )));
        }
    }
    if !LAB_TRACKS.contains(&manifest.track.as_str()) {
        return Err(invalid(format!("{label}: unknown track")));
    }
    if !matches!(manifest.tier.as_str(), "T0" | "T1" | "T2" | "T3" | "T4") {
        return Err(invalid(format!("{label}: tier must be T0..T4")));
    }
    if !(1..=3).contains(&manifest.catalog_tier) {
        return Err(invalid(format!("{label}: catalogTier must be 1..3")));
    }
    if !matches!(
        manifest.difficulty.as_str(),
        "beginner" | "intermediate" | "advanced"
    ) {
        return Err(invalid(format!("{label}: invalid difficulty")));
    }
    if !matches!(manifest.effort.as_str(), "S" | "M" | "L") {
        return Err(invalid(format!("{label}: invalid effort")));
    }
    if manifest.time_minutes == 0 || manifest.time_minutes > 480 {
        return Err(invalid(format!("{label}: timeMinutes must be 1..480")));
    }
    if manifest
        .cves
        .iter()
        .any(|cve| !cve.starts_with("CVE-") || cve.len() > 32)
    {
        return Err(invalid(format!("{label}: invalid CVE id")));
    }
    if let Some(cvss) = manifest.cvss
        && !(0.0..=10.0).contains(&cvss)
    {
        return Err(invalid(format!("{label}: cvss must be 0..10")));
    }
    if manifest.kev && manifest.cves.is_empty() {
        return Err(invalid(format!("{label}: KEV requires a CVE")));
    }
    if !matches!(
        manifest.destructive.as_str(),
        "none" | "availability" | "integrity" | "execution" | "secret_read"
    ) {
        return Err(invalid(format!("{label}: invalid destructive class")));
    }
    if manifest.destructive != "none"
        && manifest
            .warning
            .as_deref()
            .is_none_or(|warning| !is_printable(warning))
    {
        return Err(invalid(format!("{label}: destructive labs need a warning")));
    }
    if manifest.crash_expected
        && !matches!(manifest.destructive.as_str(), "availability" | "execution")
    {
        return Err(invalid(format!(
            "{label}: crashExpected requires availability or execution"
        )));
    }
    if manifest.crash_expected && !manifest.tests.iter().any(|test| test == "T6") {
        return Err(invalid(format!("{label}: crashExpected requires T6")));
    }
    if manifest.destructive == "availability" && !manifest.tests.iter().any(|test| test == "T6") {
        return Err(invalid(format!("{label}: availability labs require T6")));
    }
    if manifest.tests.iter().any(|test| {
        !matches!(
            test.as_str(),
            "T1" | "T2" | "T3" | "T4" | "T5" | "T6" | "T7" | "T8"
        )
    }) {
        return Err(invalid(format!("{label}: unknown test id")));
    }
    if manifest.tests.iter().any(|test| test == "T8") {
        return Err(invalid(format!(
            "{label}: T8 is VM-only and not allowed in M4B"
        )));
    }
    for required in ["T1", "T2", "T3", "T4", "T5", "T7"] {
        if !manifest.tests.iter().any(|test| test == required) {
            return Err(invalid(format!(
                "{label}: missing required test {required}"
            )));
        }
    }
    if !matches!(
        manifest.license_policy.as_str(),
        "original" | "compat-gpl3" | "link-only"
    ) {
        return Err(invalid(format!("{label}: invalid licensePolicy")));
    }
    if manifest.license_policy == "link-only" && manifest.licenses.redistributable {
        return Err(invalid(format!(
            "{label}: link-only content cannot be redistributable"
        )));
    }
    let license_text = format!(
        "{} {} {}",
        manifest.licenses.target, manifest.licenses.exploit, manifest.licenses.notes
    )
    .to_ascii_lowercase();
    if license_text.contains("cc by-nc-sa") || license_text.contains("cc-by-nc-sa") {
        return Err(invalid(format!(
            "{label}: CC BY-NC-SA content is forbidden in GPL"
        )));
    }
    if !is_printable(&manifest.licenses.target) || !is_printable(&manifest.licenses.exploit) {
        return Err(invalid(format!(
            "{label}: licenses target/exploit are required"
        )));
    }
    if manifest.requires.user_supplied_media {
        if manifest.licenses.redistributable {
            return Err(invalid(format!(
                "{label}: user-supplied media must not be marked redistributable"
            )));
        }
        if manifest.target.kind != "image" {
            return Err(invalid(format!(
                "{label}: user-supplied media requires an image target"
            )));
        }
        let notice = manifest.requires.license_notice.as_deref();
        if notice.is_none_or(|value| !is_printable(value) || value.len() > 500) {
            return Err(invalid(format!(
                "{label}: user-supplied media requires a licence notice"
            )));
        }
    } else if !manifest.licenses.redistributable {
        return Err(invalid(format!(
            "{label}: non-redistributable targets must be declared user-supplied media"
        )));
    }
    if !manifest.requires.user_supplied_media && manifest.requires.license_notice.is_some() {
        return Err(invalid(format!(
            "{label}: licenseNotice requires userSuppliedMedia"
        )));
    }

    let network = &manifest.network;
    if !network.internal || network.egress != "deny" || network.publish != "loopback" || network.dns
    {
        return Err(invalid(format!(
            "{label}: network must be internal, egress deny, loopback publish and DNS off"
        )));
    }
    if network.subnet_pool != SUBNET_POOL {
        return Err(invalid(format!(
            "{label}: subnetPool must be {SUBNET_POOL}"
        )));
    }

    let limits = &manifest.limits;
    if !limits.cpus.is_finite()
        || limits.cpus <= 0.0
        || limits.cpus > 8.0
        || !limits.min_cpus.is_finite()
        || limits.min_cpus <= 0.0
        || limits.min_cpus > limits.cpus
    {
        return Err(invalid(format!("{label}: invalid CPU limits")));
    }
    if limits.memory_mb < 64
        || limits.min_memory_mb < 64
        || limits.min_memory_mb > limits.memory_mb
        || limits.memory_swap_mb != limits.memory_mb
    {
        return Err(invalid(format!(
            "{label}: memory limits require memorySwapMb == memoryMb and min <= default"
        )));
    }
    if limits.pids < 16
        || limits.nofile < 64
        || limits.disk_mb < 16
        || !(60..=14_400).contains(&limits.runtime_max_sec)
        || !(1..=60).contains(&limits.stop_timeout_sec)
    {
        return Err(invalid(format!("{label}: invalid limit bounds")));
    }
    if (manifest.crash_expected || manifest.destructive == "availability")
        && limits.runtime_max_sec > 900
    {
        return Err(invalid(format!(
            "{label}: destructive availability labs must stop within 900 s"
        )));
    }

    let attacker = &manifest.attacker;
    if pinned_digest(&attacker.image).is_none() {
        return Err(invalid(format!(
            "{label}: attacker image must be digest-pinned"
        )));
    }
    if attacker.command.is_empty()
        || attacker
            .command
            .iter()
            .any(|argument| !is_printable(argument) || argument.len() > 256)
    {
        return Err(invalid(format!(
            "{label}: attacker command must be non-empty printable argv"
        )));
    }
    if !attacker.cpus.is_finite()
        || attacker.cpus <= 0.0
        || attacker.cpus > 8.0
        || attacker.memory_mb < 64
        || attacker.pids < 16
        || !(10..=300).contains(&attacker.timeout_sec)
    {
        return Err(invalid(format!("{label}: invalid attacker limits")));
    }

    let reset = &manifest.reset;
    if reset.strategy != "recreate" || !reset.wipe_volumes {
        return Err(invalid(format!(
            "{label}: container labs require recreate reset with volume wipe"
        )));
    }
    for required in [
        "no_containers",
        "no_network",
        "no_ports",
        "no_volumes",
        "no_processes",
    ] {
        if !reset.verify.iter().any(|item| item == required) {
            return Err(invalid(format!("{label}: reset verify missing {required}")));
        }
    }

    let target = &manifest.target;
    if target.target_type != "container" || target.runtime != "podman" {
        return Err(invalid(format!(
            "{label}: only rootless Podman containers are supported"
        )));
    }
    if target.arch.is_empty()
        || target
            .arch
            .iter()
            .any(|arch| !matches!(arch.as_str(), "amd64" | "arm64"))
    {
        return Err(invalid(format!("{label}: target arch must be amd64/arm64")));
    }
    if target.container_port == 0 {
        return Err(invalid(format!("{label}: containerPort is required")));
    }
    if !matches!(target.health.health_type.as_str(), "http" | "tcp") {
        return Err(invalid(format!("{label}: health type must be http or tcp")));
    }
    if target.health.health_type == "http"
        && (!target.health.path.starts_with('/')
            || !is_printable(&target.health.path)
            || target.health.path.len() > 256)
    {
        return Err(invalid(format!("{label}: invalid health path")));
    }
    if !(100..=599).contains(&target.health.expect_status)
        || !(5..=180).contains(&target.health.timeout_sec)
    {
        return Err(invalid(format!(
            "{label}: invalid health expectation or timeout"
        )));
    }
    if target.shell.is_empty()
        || target
            .shell
            .iter()
            .any(|argument| !is_printable(argument) || argument.len() > 128)
        || !target.shell[0].starts_with('/')
    {
        return Err(invalid(format!("{label}: invalid shell argv")));
    }
    let target_file_names: Vec<&str> = files
        .iter()
        .filter_map(|file| file.name.strip_prefix("target/"))
        .collect();
    for name in &target_file_names {
        if !validate_target_file_name(name) {
            return Err(invalid(format!("{label}: unsafe target file {name}")));
        }
    }
    let has_target_file = |name: &str| {
        files
            .iter()
            .any(|file| file.name == format!("target/{name}") && !file.content.trim().is_empty())
    };
    if target.containerfile != "target/Containerfile" || !has_target_file("Containerfile") {
        return Err(invalid(format!(
            "{label}: target/Containerfile is required"
        )));
    }
    match target.kind.as_str() {
        "image" => {
            if target.image.as_deref().and_then(pinned_digest).is_none() {
                return Err(invalid(format!(
                    "{label}: target image must be digest-pinned"
                )));
            }
            if target.base_image.is_some()
                || target.patched_base_image.is_some()
                || target.build_args.is_some()
                || target.patched_build_args.is_some()
            {
                return Err(invalid(format!(
                    "{label}: image labs cannot define build args or build bases"
                )));
            }
            if let Some(patched) = &target.patched_image {
                if pinned_digest(patched).is_none() {
                    return Err(invalid(format!(
                        "{label}: patched image must be digest-pinned"
                    )));
                }
                if target.patched_recipe.is_some() {
                    return Err(invalid(format!(
                        "{label}: patched image and recipe are mutually exclusive"
                    )));
                }
            } else {
                let Some(recipe) = target.patched_recipe.as_deref() else {
                    return Err(invalid(format!(
                        "{label}: image labs need a pinned patchedImage or a patchedRecipe"
                    )));
                };
                if !is_printable(recipe)
                    || !(recipe == "patch.md" || recipe == "target/Containerfile")
                {
                    return Err(invalid(format!(
                        "{label}: patchedRecipe must be patch.md or target/Containerfile"
                    )));
                }
            }
        }
        "build" => {
            if target.image.is_some()
                || target.patched_image.is_some()
                || target.patched_recipe.is_some()
            {
                return Err(invalid(format!(
                    "{label}: build labs use baseImage and build args only"
                )));
            }
            if target
                .base_image
                .as_deref()
                .and_then(pinned_digest)
                .is_none()
            {
                return Err(invalid(format!(
                    "{label}: build baseImage must be digest-pinned"
                )));
            }
            if let Some(patched_base) = &target.patched_base_image {
                if pinned_digest(patched_base).is_none() {
                    return Err(invalid(format!(
                        "{label}: patchedBaseImage must be digest-pinned"
                    )));
                }
                if !get("target/Containerfile").contains("ARG BASE_IMAGE") {
                    return Err(invalid(format!(
                        "{label}: patchedBaseImage requires ARG BASE_IMAGE in the Containerfile"
                    )));
                }
            }
            for args in [
                target.build_args.as_ref(),
                target.patched_build_args.as_ref(),
            ] {
                let Some(args) = args else {
                    return Err(invalid(format!(
                        "{label}: build labs need vulnerable and patched build args"
                    )));
                };
                if args.is_empty() {
                    return Err(invalid(format!("{label}: build args must be non-empty")));
                }
                for (key, value) in args {
                    if key.is_empty()
                        || key.len() > 64
                        || !key.chars().all(|character| {
                            character.is_ascii_uppercase()
                                || character.is_ascii_digit()
                                || character == '_'
                        })
                        || !is_printable(value)
                        || value.len() > 128
                    {
                        return Err(invalid(format!("{label}: invalid build arg {key}")));
                    }
                }
            }
        }
        _ => {
            return Err(invalid(format!(
                "{label}: target kind must be image or build"
            )));
        }
    }

    if expected.vulnerable.marker.is_empty()
        || expected.vulnerable.marker.len() > 200
        || !is_printable(&expected.vulnerable.marker)
        || !(1..=5).contains(&expected.vulnerable.max_attempts)
        || !(5..=300).contains(&expected.vulnerable.timeout_sec)
    {
        return Err(invalid(format!(
            "{label}: invalid expected vulnerable marker or bounds"
        )));
    }
    if !expected.patched.marker_absent || !expected.patched.target_healthy {
        return Err(invalid(format!(
            "{label}: patched control must require marker absent and healthy target"
        )));
    }
    if !expected.reset.ports_closed
        || !expected.reset.containers_gone
        || !expected.reset.network_gone
        || !expected.reset.volumes_gone
    {
        return Err(invalid(format!(
            "{label}: reset expectations must require full cleanup"
        )));
    }
    if expected.limits.memory_mb != limits.memory_mb
        || expected.limits.pids != limits.pids
        || !expected.limits.host_load_max.is_finite()
        || expected.limits.host_load_max <= 0.0
    {
        return Err(invalid(format!(
            "{label}: expected limits must match manifest limits"
        )));
    }

    for (name, content, minimum) in [
        ("README.md", get("README.md"), 120),
        ("patch.md", get("patch.md"), 80),
        ("detect.md", get("detect.md"), 80),
        ("exploit/exploit.py", get("exploit/exploit.py"), 120),
    ] {
        if content.trim().len() < minimum {
            return Err(invalid(format!("{label}: {name} is missing or too short")));
        }
    }
    let exploit = get("exploit/exploit.py");
    if !exploit.contains("assert_target_allowed")
        || !exploit.contains("CRUCIBLE_LAB_TOKEN")
        || !exploit.contains("CRUCIBLE_LAB_CIDR")
    {
        return Err(invalid(format!(
            "{label}: exploit must start with the target guard"
        )));
    }
    if manifest.content.briefing != "README.md"
        || manifest.content.walkthrough != "README.md"
        || manifest.content.exploit != "exploit/exploit.py"
        || manifest.content.patch != "patch.md"
        || manifest.content.detect != "detect.md"
        || manifest.content.expected != "expected.json"
    {
        return Err(invalid(format!(
            "{label}: content paths must match the embedded layout"
        )));
    }
    for name in map.keys() {
        let allowed = matches!(
            *name,
            "lab.json"
                | "README.md"
                | "patch.md"
                | "detect.md"
                | "expected.json"
                | "exploit/exploit.py"
        ) || name.starts_with("target/");
        if !allowed {
            return Err(invalid(format!("{label}: unexpected lab file {name}")));
        }
    }
    Ok(())
}

fn content_from_files(
    manifest: LabManifest,
    expected: LabExpected,
    files: Vec<LabFile>,
    source: &str,
    version: Option<String>,
    author: Option<String>,
    signature_status: Option<String>,
) -> Result<LabContent, AppError> {
    let map = file_map(&files);
    let read = |name: &str| map.get(name).copied().unwrap_or("").to_string();
    let target_files = files
        .iter()
        .filter_map(|file| {
            file.name.strip_prefix("target/").map(|name| LabFile {
                name: name.to_string(),
                content: file.content.clone(),
            })
        })
        .collect();
    Ok(LabContent {
        manifest,
        expected,
        readme: read("README.md"),
        patch: read("patch.md"),
        detect: read("detect.md"),
        exploit: read("exploit/exploit.py"),
        target_files,
        files,
        source: source.to_string(),
        version,
        author,
        signature_status,
    })
}

fn embedded_files(lab: &EmbeddedLab) -> Vec<LabFile> {
    let mut files = vec![
        LabFile {
            name: "lab.json".to_string(),
            content: lab.manifest.to_string(),
        },
        LabFile {
            name: "README.md".to_string(),
            content: lab.readme.to_string(),
        },
        LabFile {
            name: "patch.md".to_string(),
            content: lab.patch.to_string(),
        },
        LabFile {
            name: "detect.md".to_string(),
            content: lab.detect.to_string(),
        },
        LabFile {
            name: "expected.json".to_string(),
            content: lab.expected.to_string(),
        },
        LabFile {
            name: "exploit/exploit.py".to_string(),
            content: lab.exploit.to_string(),
        },
    ];
    for file in lab.target_files {
        files.push(LabFile {
            name: format!("target/{}", file.name),
            content: file.content.to_string(),
        });
    }
    files
}

fn content_from_embedded(lab: &EmbeddedLab) -> Result<LabContent, AppError> {
    let manifest: LabManifest = serde_json::from_str(lab.manifest)
        .map_err(|error| invalid(format!("lab {} manifest is invalid: {error}", lab.id)))?;
    let expected: LabExpected = serde_json::from_str(lab.expected)
        .map_err(|error| invalid(format!("lab {} expected is invalid: {error}", lab.id)))?;
    let files = embedded_files(lab);
    validate_lab_files(&manifest, &expected, &files, lab.id)?;
    content_from_files(manifest, expected, files, "embedded", None, None, None)
}

pub fn lab_contents() -> Result<Vec<LabContent>, AppError> {
    let mut contents = Vec::with_capacity(LABS.len());
    for lab in LABS {
        contents.push(content_from_embedded(lab)?);
    }
    Ok(contents)
}

pub fn load_lab_content_dir(
    lab_root: &Path,
    expected_id: &str,
    source: &str,
    version: Option<String>,
    author: Option<String>,
    signature_status: Option<String>,
) -> Result<LabContent, AppError> {
    for entry in fs::read_dir(lab_root)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let allowed = matches!(
            name.as_str(),
            "lab.json"
                | "README.md"
                | "patch.md"
                | "detect.md"
                | "expected.json"
                | "exploit"
                | "target"
        );
        if !allowed {
            return Err(invalid(format!(
                "{expected_id}: unexpected lab file {name}"
            )));
        }
    }
    let read_file = |relative: &str, limit: usize| -> Result<Option<LabFile>, AppError> {
        let path = lab_root.join(relative);
        match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    return Err(invalid(format!(
                        "{expected_id}: {relative} is not a regular file"
                    )));
                }
                if metadata.len() as usize > limit {
                    return Err(invalid(format!("{expected_id}: {relative} is too large")));
                }
                let content = fs::read_to_string(&path)
                    .map_err(|_| invalid(format!("{expected_id}: {relative} is not UTF-8")))?;
                Ok(Some(LabFile {
                    name: relative.to_string(),
                    content,
                }))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error.into()),
        }
    };
    let mut files = Vec::new();
    for relative in [
        "lab.json",
        "README.md",
        "patch.md",
        "detect.md",
        "expected.json",
        "exploit/exploit.py",
    ] {
        let file = read_file(relative, 256 * 1024)?
            .ok_or_else(|| invalid(format!("{expected_id}: {relative} is missing")))?;
        files.push(file);
    }
    let target_root = lab_root.join("target");
    let metadata = fs::symlink_metadata(&target_root)
        .map_err(|_| invalid(format!("{expected_id}: target directory is missing")))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(invalid(format!(
            "{expected_id}: target must be a directory"
        )));
    }
    let mut target_files = Vec::new();
    collect_target_files(&target_root, "", &mut target_files)?;
    target_files.sort_by(|left, right| left.name.cmp(&right.name));
    if target_files.is_empty() {
        return Err(invalid(format!("{expected_id}: target has no files")));
    }
    for file in target_files {
        files.push(file);
    }
    let map = file_map(&files);
    let manifest_text = map
        .get("lab.json")
        .ok_or_else(|| invalid(format!("{expected_id}: lab.json is missing")))?;
    let expected_text = map
        .get("expected.json")
        .ok_or_else(|| invalid(format!("{expected_id}: expected.json is missing")))?;
    let manifest: LabManifest = serde_json::from_str(manifest_text)
        .map_err(|error| invalid(format!("{expected_id}: lab.json is invalid: {error}")))?;
    let expected: LabExpected = serde_json::from_str(expected_text)
        .map_err(|error| invalid(format!("{expected_id}: expected.json is invalid: {error}")))?;
    validate_lab_files(&manifest, &expected, &files, expected_id)?;
    content_from_files(
        manifest,
        expected,
        files,
        source,
        version,
        author,
        signature_status,
    )
}

fn collect_target_files(
    root: &Path,
    prefix: &str,
    output: &mut Vec<LabFile>,
) -> Result<(), AppError> {
    if output.len() >= 64 {
        return Err(invalid("lab target contains too many files"));
    }
    let entries = fs::read_dir(root)?;
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let relative = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        if !validate_target_file_name(&relative) {
            return Err(invalid(format!("unsafe lab target file name: {relative}")));
        }
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_symlink() {
            return Err(invalid(format!("lab target file is a symlink: {relative}")));
        }
        if metadata.is_dir() {
            collect_target_files(&path, &relative, output)?;
        } else if metadata.is_file() {
            if metadata.len() as usize > 256 * 1024 {
                return Err(invalid(format!("lab target file is too large: {relative}")));
            }
            let content = fs::read_to_string(&path)
                .map_err(|_| invalid(format!("lab target file is not UTF-8: {relative}")))?;
            output.push(LabFile {
                name: format!("target/{relative}"),
                content,
            });
        } else {
            return Err(invalid(format!(
                "lab target file is not regular: {relative}"
            )));
        }
    }
    Ok(())
}

pub fn catalog() -> Result<LabCatalogFile, AppError> {
    let catalog: LabCatalogFile = serde_json::from_str(CATALOG)
        .map_err(|error| invalid(format!("lab catalog is invalid: {error}")))?;
    if catalog.schema != CATALOG_SCHEMA {
        return Err(invalid(format!(
            "lab catalog schema must be {CATALOG_SCHEMA}"
        )));
    }
    let labs = lab_contents()?;
    let mut path_ids = Vec::new();
    for path in &catalog.paths {
        if !is_slug(&path.id)
            || !path_ids.iter().all(|existing| existing != &path.id)
            || !is_printable(&path.name)
            || !is_printable(&path.description)
            || path.labs.is_empty()
        {
            return Err(invalid("lab catalog path is invalid or duplicated"));
        }
        path_ids.push(path.id.clone());
        for lab_id in &path.labs {
            let lab = labs
                .iter()
                .find(|lab| &lab.manifest.id == lab_id)
                .ok_or_else(|| {
                    invalid(format!(
                        "catalog path {} references unknown lab {lab_id}",
                        path.id
                    ))
                })?;
            if lab.manifest.track != path.track {
                return Err(invalid(format!(
                    "catalog path {} track does not match lab {lab_id}",
                    path.id
                )));
            }
        }
    }
    Ok(catalog)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn embedded_lab(id: &str) -> &'static EmbeddedLab {
        LABS.iter().find(|lab| lab.id == id).expect("lab")
    }

    fn clone_lab(id: &str) -> (LabManifest, LabExpected, Vec<LabFile>) {
        let lab = embedded_lab(id);
        let manifest: LabManifest = serde_json::from_str(lab.manifest).expect("manifest");
        let expected: LabExpected = serde_json::from_str(lab.expected).expect("expected");
        (manifest, expected, embedded_files(lab))
    }

    #[test]
    fn embedded_lab_content_and_catalog_are_valid() {
        let labs = lab_contents().expect("labs");
        assert_eq!(labs.len(), 29);
        for id in [
            "reflected-xss",
            "stored-xss",
            "dom-xss",
            "csrf",
            "ssrf",
            "auth-idor",
            "deserialization",
            "nextjs-middleware",
            "tomcat-partial-put",
            "struts2-s2-045",
            "ofbiz-auth-bypass",
            "gitlab-file-read",
            "teamcity-bypass",
            "weblogic-console",
            "sambacry",
            "heartbleed",
            "erlang-ssh",
            "wordpress-wp2shell",
            "tomcat-tribes",
        ] {
            assert!(labs.iter().any(|lab| lab.manifest.id == id), "missing {id}");
        }
        assert!(labs.iter().any(|lab| lab.manifest.id == "vsftpd-backdoor"));
        assert!(
            labs.iter()
                .any(|lab| lab.manifest.destructive == "availability")
        );
        assert!(
            labs.iter()
                .any(|lab| lab.manifest.requires.user_supplied_media
                    && !lab.manifest.licenses.redistributable)
        );
        let catalog = catalog().expect("catalog");
        assert!(catalog.paths.len() >= 4);
        assert!(
            catalog
                .paths
                .iter()
                .any(|path| path.labs.contains(&"stack-overflow".to_string()))
        );
    }

    #[test]
    fn manifest_validation_rejects_unsafe_or_incomplete_labs() {
        let lab = embedded_lab("reflected-xss");
        let (mut manifest, expected, files) = clone_lab("reflected-xss");
        manifest.network.internal = false;
        assert!(validate_lab_files(&manifest, &expected, &files, lab.id).is_err());
        let (mut manifest, _, files) = clone_lab("reflected-xss");
        manifest.network.publish = "all".to_string();
        assert!(validate_lab_files(&manifest, &expected, &files, lab.id).is_err());
        let (mut manifest, _, files) = clone_lab("reflected-xss");
        manifest.target.base_image = Some("docker.io/library/python:3.12-alpine".to_string());
        assert!(validate_lab_files(&manifest, &expected, &files, lab.id).is_err());
        let (mut manifest, _, files) = clone_lab("reflected-xss");
        manifest.limits.memory_swap_mb = manifest.limits.memory_mb + 1;
        assert!(validate_lab_files(&manifest, &expected, &files, lab.id).is_err());
        let (mut manifest, _, files) = clone_lab("reflected-xss");
        manifest.licenses.notes = "Copied from CC BY-NC-SA 4.0".to_string();
        assert!(validate_lab_files(&manifest, &expected, &files, lab.id).is_err());
        let (mut manifest, _, files) = clone_lab("reflected-xss");
        manifest.destructive = "availability".to_string();
        manifest.warning = None;
        assert!(validate_lab_files(&manifest, &expected, &files, lab.id).is_err());
        let (mut manifest, _, files) = clone_lab("reflected-xss");
        manifest.tests.retain(|test| test != "T5");
        assert!(validate_lab_files(&manifest, &expected, &files, lab.id).is_err());
        let (manifest, mut expected_bad, files) = clone_lab("reflected-xss");
        expected_bad.vulnerable.marker.clear();
        assert!(validate_lab_files(&manifest, &expected_bad, &files, lab.id).is_err());
        let (manifest, mut expected_limits, files) = clone_lab("reflected-xss");
        expected_limits.limits.pids += 1;
        assert!(validate_lab_files(&manifest, &expected_limits, &files, lab.id).is_err());
    }

    #[test]
    fn capability_gates_validate_user_media_licensing_and_patched_bases() {
        let lab = embedded_lab("teamcity-bypass");
        let (manifest, expected, files) = clone_lab("teamcity-bypass");
        validate_lab_files(&manifest, &expected, &files, lab.id).expect("valid user-supplied lab");
        let (mut bad, _, files) = clone_lab("teamcity-bypass");
        bad.licenses.redistributable = true;
        assert!(validate_lab_files(&bad, &expected, &files, lab.id).is_err());
        let (mut bad, _, files) = clone_lab("teamcity-bypass");
        bad.requires.license_notice = None;
        assert!(validate_lab_files(&bad, &expected, &files, lab.id).is_err());
        let (mut bad, _, files) = clone_lab("teamcity-bypass");
        bad.requires.user_supplied_media = false;
        assert!(validate_lab_files(&bad, &expected, &files, lab.id).is_err());
        let (mut bad, _, files) = clone_lab("reflected-xss");
        bad.licenses.redistributable = false;
        assert!(validate_lab_files(&bad, &expected, &files, lab.id).is_err());
        let lab = embedded_lab("tomcat-partial-put");
        let (manifest, expected, files) = clone_lab("tomcat-partial-put");
        validate_lab_files(&manifest, &expected, &files, lab.id).expect("patched base lab");
        let (mut bad, _, mut files) = clone_lab("tomcat-partial-put");
        bad.target.patched_base_image = Some("docker.io/library/tomcat:9.0.99".to_string());
        assert!(validate_lab_files(&bad, &expected, &files, lab.id).is_err());
        for file in files.iter_mut() {
            if file.name == "target/Containerfile" {
                file.content =
                    "FROM docker.io/library/tomcat@sha256:".to_string() + &"a".repeat(64) + "\n";
            }
        }
        assert!(validate_lab_files(&bad, &expected, &files, lab.id).is_err());
    }

    #[test]
    fn target_file_names_are_relative_and_flat_or_nested_without_traversal() {
        assert!(validate_target_file_name("Containerfile"));
        assert!(validate_target_file_name("pages/index.js"));
        assert!(!validate_target_file_name("../escape"));
        assert!(!validate_target_file_name("/etc/passwd"));
        assert!(!validate_target_file_name("pages/../../escape"));
        assert!(!validate_target_file_name("bad name"));
        assert!(!validate_target_file_name("bad\\name"));
        assert!(!validate_target_file_name(""));
    }

    #[test]
    fn pinned_digest_rejects_tags_and_malformed_digests() {
        assert!(
            pinned_digest(
                "docker.io/library/php@sha256:60111400ff77bdc44fa79b4f072afe49a42abba71e0846ad496be4761dc9c11a"
            )
            .is_some()
        );
        assert!(pinned_digest("docker.io/library/php:8.4.26-apache").is_none());
        assert!(pinned_digest("docker.io/library/php@sha256:xyz").is_none());
        assert!(
            pinned_digest(
                "-bad@sha256:60111400ff77bdc44fa79b4f072afe49a42abba71e0846ad496be4761dc9c11a"
            )
            .is_none()
        );
    }

    #[test]
    fn lab_directory_loader_round_trips_embedded_content_and_rejects_extras() {
        let directory = tempfile::tempdir().expect("tempdir");
        let content = lab_contents()
            .expect("labs")
            .into_iter()
            .find(|lab| lab.manifest.id == "nextjs-middleware")
            .expect("lab");
        for file in &content.files {
            let path = directory.path().join(&file.name);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).expect("parent");
            }
            fs::write(&path, &file.content).expect("write");
        }
        let loaded = load_lab_content_dir(
            directory.path(),
            "nextjs-middleware",
            "installed",
            None,
            None,
            None,
        )
        .expect("load");
        assert_eq!(loaded.manifest.id, "nextjs-middleware");
        assert!(
            loaded
                .files
                .iter()
                .any(|file| file.name == "target/pages/admin.js")
        );
        let extra = directory.path().join("extra.txt");
        fs::write(&extra, "extra").expect("extra");
        assert!(
            load_lab_content_dir(
                directory.path(),
                "nextjs-middleware",
                "installed",
                None,
                None,
                None
            )
            .is_err()
        );
    }
}
