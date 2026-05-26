# Privacy Rules for Privacy Threat Analysis

Privacy threat analysis is critical to verify the privacy posture of an application just like the security threat analysis is important for the secure software development lifecycle.

## About Privacy Rules in `pkg/risks/privacy`

The folder `pkg/risks/privacy` contains the implementation of various privacy rules in Go (`.go` files) that are used to identify and assess privacy risks in a system model. These rules analyze the system's architecture, data assets, and technical assets to detect potential privacy violations and generate corresponding risks. Each rule is designed to address specific privacy concerns, such as improper data management, lack of access mechanisms, etc. These rules are similar to how the in-build security rules are implemented within [Threagile](https://threagile.io/) to detect security risks. We leverage the [Threagile repository](https://github.com/Threagile/threagile) to realise the privacy rules. 

These privacy rules have been aligned with the [LINDDUN](https://linddun.org/) privacy threat modeling framework for user reference. LINDDUN is designed to help identify and mitigate privacy threats in software systems and IT landscapes. The privacy rules' risk-detection logic and their mitigations can address some of the types of risks that are referred in the threat categories from [LINDDUN Threat Trees](https://linddun.org/threat-trees/). These categories are `Linking`, `Identifying`, `Data Disclosure`, `Unawareness and Non-compliance`. Two of the twelve rules detect risks described in the `Operator-Side Data Leakage` risk identified in the [OWASP](https://owasp.org/) [Top 10 Privacy Risks 2021](https://owasp.org/www-project-top-10-privacy-risks/).

## Background

### LINDDUN
[LINDDUN](https://linddun.org/) is a privacy threat modeling framework designed to help identify and mitigate privacy threats in software systems and IT landscapes. It provides a structured and systematic approach to analyze potential privacy issues early in the development lifecycle, supporting the principles of privacy-by-design.   

The name LINDDUN is an acronym representing seven key privacy threat categories it focuses on:   

1. **`Linking`**: Threats related to combining different pieces of data, potentially from various sources, to build a more comprehensive picture of an individual, even if the individual's identity isn't directly revealed.
2. **`Identifying`**: Threats where an individual's identity can be determined from data that is not intended to be identifying.
3. **`Non-repudiation`**: Threats where an individual cannot deny having performed a specific action because there is irrefutable evidence linked to them.   
4. **`Detecting`**: Threats related to discovering the existence of data or an event, even if the content of the data is not revealed. This can still be sensitive information.
5. **`Data Disclosure`**: Threats involving the unauthorized or excessive exposure of personal data.   
6. **`Unawareness`**: Threats where individuals are not sufficiently informed about how their data is being processed or lack control over it.   
7. **`Non-compliance`**: Threats arising from the failure to comply with relevant privacy regulations, policies, or legal requirements.   


## Overview of Privacy Rules

The privacy rules are implemented as Go files in this folder. Each rule is encapsulated in a struct and provides the following key methods:
- **`Category()`**: Defines the metadata for the rule, including its title, description, and detection logic.
- **`GenerateRisks(model *types.Model) ([]*types.Risk, error)`**: Analyzes the system model and generates risks based on the rule's detection logic.
- **`createRisk(...)`**: Creates a risk object with details about the identified issue.

### List of Privacy Rules

1. **`custom-privacy-data-disclosure-by-unnecessary-propagation-rule.go`**
   - Detects risks where personal data (PI) is unnecessarily propagated to technical assets that do not require it, violating data minimization principles.
   - Similar classes of risks are described in the threat Data Disclosure
(DD3.2) referred in [LINDDUN Threat Tree](https://linddun.org/threat-trees/).

2. **`custom-privacy-data-disclosure-by-unnecessary-retention-rule.go`**
   - Identifies risks where personal data (PI) is retained by a technical asset beyond its operational need, violating data retention policies.
   - Similar classes of risks are described in the  threat Data Disclosure
(DD3.4) referred in [LINDDUN Threat Tree](https://linddun.org/threat-trees/).

3. **`custom-privacy-data-minimization-and-destruction-rule.go`**
   - Detects risks where personal data (PI) is received but not sent, stored, or processed, violating data minimization principles.
   - Similar classes of risks are described in the threat Data Disclosure
(DD1.1) referred in [LINDDUN Threat Tree](https://linddun.org/threat-trees/).

4. **`custom-privacy-data-minimization-and-exclusion-rule.go`**
   - Identifies risks where personal data is received by a technical asset but is not used, violating data minimization and exclusion principles.
   - Similar classes of risks are described in the threat Non-Compliance
(Nc1.1.2) referred in [LINDDUN Threat Tree](https://linddun.org/threat-trees/).

5. **`custom-privacy-disclosure-by-publishing-rule.go`**
   - Flags risks where personal data is published or stored in internet-facing systems or external entities, leading to potential disclosure.
   - Similar classes of risks are described in the threat Data Disclosure (DD.4.2) referred in [LINDDUN Threat Tree](https://linddun.org/threat-trees/).

6. **`custom-privacy-improper-pi-management-rule.go`**
   - Detects risks when the organization lacks proper data lifecycle management, flagging all personal data assets as improperly managed.
   - Similar classes of risks are described in the threat Non-compliance (Nc.2) referred in [LINDDUN Threat Tree](https://linddun.org/threat-trees/).

7. **`custom-privacy-insecure-data-storage-rule.go`**
   - Identifies risks where personal data is stored without encryption in persistent storage systems.
   - Similar classes of risks are described in the threat `Operator-Side Data Leakage` referred in [OWASP](https://owasp.org/www-project-top-10-privacy-risks/).

8. **`custom-privacy-insufficient-access-management-rule.go`**
   - Flags risks where personal data is transferred without proper authentication or authorization mechanisms.
   - Similar classes of risks are described in the threat `Operator-Side Data Leakage` referred in [OWASP](https://owasp.org/www-project-top-10-privacy-risks/).

9. **`custom-privacy-lack-of-data-access-mechanism-rule.go`**
   - Detects risks when the system does not provide mechanisms for users to access their personal data.
   - Similar classes of risks are described in the threat Unawareness and Unintervenability (U.2.2) referred in [LINDDUN Threat Tree](https://linddun.org/threat-trees/).

10. **`custom-privacy-linking-through-unique-or-quasi-identifier-combination-rule.go`**
      - Identifies risks where data subjects can be linked using direct identifiers (DI) or combinations of quasi-identifiers (QI) exceeding a threshold.
      - Similar classes of risks are described in the threat Linking (L.1.1, L.2.1.1, L.2.1.2) referred in [LINDDUN Threat Tree](https://linddun.org/threat-trees/).

11. **`custom-privacy-receiving-identifying-data-rule.go`**
      - Flags risks where non-authenticating or non-network management systems receive direct identifiers (DI) or quasi-identifiers (QI).
      - Similar classes of risks are described in the threat Identifiability (I.1, I.2.1) referred in [LINDDUN Threat Tree](https://linddun.org/threat-trees/).

12. **`custom-privacy-storing-identifying-data-rule.go`**
    - Detects risks where technical assets store direct identifiers (DI) or combinations of quasi-identifiers (QI) exceeding a threshold.
    - Similar classes of risks are described in the threat Identifiability (I.2) referred in [LINDDUN Threat Tree](https://linddun.org/threat-trees/).

---

## Corresponding Test Files

The corresponding test files for these privacy rules are stored in the `demo/privacy` folder. These files are written in YAML format and are used to validate the behavior of the privacy rules against predefined scenarios.

### Structure of Test Files

Each test file contains System Model: A representation of the system's architecture:
- technical assets
- data assets
- technical and data assets' relationships

### Running Tests

To run the tests:

1. Build the docker image:
   ```
   docker build --no-cache --platform linux/x86_64 --pull --rm -f "Dockerfile.local" -t threagile:privacy20250501 "."
   ```

2. Start the server based on the Threagile image consisting of the privacy rules:
   ```
   docker run --rm -it --shm-size=256m -p 8080:8080 --name threagile-server --mount 'type=volume,src=threagile-storage,dst=/data,readonly=false' threagile:privacy20250501 server 8080
   ```

3. Navigate to the following link in the browser:
   ```
   http://localhost:8080/
   ```

4. On complete page load, click `Choose File` button and choose the .yaml file for the model that you need to evaluate for privacy risks. After choosing, click `Analyze`. The test model (.yaml) files for privacy are located at `demo/privacy/`.

5. Once the analysis is complete, a report, e.g. `threagile-result.zip`, will be downloaded. Unzip and open the `risks.xlsx` file for viewing the privacy risks along with security risks, if any.
## Contributors
- Nitish M. Uplavikar
   - Research Engineer, Comcast Cable Communications
   - nitish_uplavikar@comcast.com
- Nuray Baltaci Akhuseyinoglu
   - Research Engineer, Comcast Cable Communications
   - Nuray_BaltaciAkhuseyinoglu@comcast.com
- Bahman Rashidi
   - Sr. Director, Comcast Cable Communications
   - bahman_rashidi@comcast.com

# Threagile

[![Threagile Community Chat](https://badges.gitter.im/Threagile/community.svg)](https://gitter.im/Threagile/community)

## Agile Threat Modeling Toolkit
Threagile (see [threagile.io](https://threagile.io) for more details) is an open-source toolkit for
agile threat modeling:

It allows to model an architecture with its assets in an agile fashion as a YAML file directly inside the IDE.
Upon execution of the Threagile toolkit all standard risk rules (as well as individual custom rules if present)
are checked against the architecture model. You can find more information about model schema [here](./docs/model.md).

The tool have various [commands](./docs/commands.md) and is highly configurable via [flags](./docs/flags.md) and [config](./docs/config.md).

We know that modifying yaml file via text editor may be tough and to simplify it we introduced:

- [includes](./docs/includes.md)
- [macros](./docs/macros.md)

Efforts on UI are ongoing and there are few attempts to do it although that is far from being ready.

[Here](./docs/how-to.md) may be useful use cases on how others are using the tool and may be helpful to simplify onboarding of Threagile tool for your team.

Threagile now contains 12 privacy rules that detect privacy risks for a given architecture model (in a YAML file). These privacy rules detect risks which could be classified under threat categories like `Linking`, `Identifying`, `Data Disclosure`, `Unawareness` and `Non-compliance` found in the [LINDDUN](https://linddun.org/) privacy threat modeling framework. More details can be found in the [privacy-rules doc](./docs/privacy-rules.md).

## Execution via Docker Container
The easiest way to execute Threagile on the commandline is via its Docker container:

```shell
    docker run --rm -it threagile/threagile --help
```

Which will give you an output with possible flags that can be used with Threagile.

```
      _____ _                          _ _
     |_   _| |__  _ __ ___  __ _  __ _(_) | ___
       | | | '_ \| '__/ _ \/ _` |/ _` | | |/ _ \
       | | | | | | | |  __/ (_| | (_| | | |  __/
       |_| |_| |_|_|  \___|\__,_|\__, |_|_|\___|
                                 |___/
    Threagile - Agile Threat Modeling


    Documentation: https://threagile.io
    Docker Images: https://hub.docker.com/r/threagile/threagile
    Sourcecode: https://github.com/threagile
    License: Open-Source (MIT License)
    Version: 1.0.0 (20231104141112)


    Usage: threagile [options]


    Options:

      -background string
        	background pdf file (default "background.pdf")
      -create-editing-support
        	just create some editing support stuff in the output directory
      -create-example-model
        	just create an example model named threagile-example-model.yaml in the output directory
      -create-stub-model
        	just create a minimal stub model named threagile-stub-model.yaml in the output directory
      -custom-risk-rules-plugins string
        	comma-separated list of plugins (.so shared object) file names with custom risk rules to load
      -diagram-dpi int
        	DPI used to render: maximum is 240 (default 120)
      -execute-model-macro string
        	Execute model macro (by ID)
      -generate-data-asset-diagram
        	generate data asset diagram (default true)
      -generate-data-flow-diagram
        	generate data-flow diagram (default true)
      -generate-report-pdf
        	generate report pdf, including diagrams (default true)
      -generate-risks-excel
        	generate risks excel (default true)
      -generate-risks-json
        	generate risks json (default true)
      -generate-stats-json
        	generate stats json (default true)
      -generate-tags-excel
        	generate tags excel (default true)
      -generate-technical-assets-json
        	generate technical assets json (default true)
      -ignore-orphaned-risk-tracking
        	ignore orphaned risk tracking (just log them) not matching a concrete risk
      -list-model-macros
        	print model macros
      -list-risk-rules
        	print risk rules
      -list-types
        	print type information (enum values to be used in models)
      -model string
        	input model yaml file (default "threagile.yaml")
      -output string
        	output directory (default ".")
      -print-3rd-party-licenses
        	print 3rd-party license information
      -print-license
        	print license information
      -server int
        	start a server (instead of commandline execution) on the given port
      -skip-risk-rules string
        	comma-separated list of risk rules (by their ID) to skip
      -verbose
        	verbose output
      -version
        	print version


    Examples:

    If you want to create an example model (via docker) as a starting point to learn about Threagile just run:
     docker run --rm -it -v "$(pwd)":/app/work threagile/threagile --create-example-model --output /app/work

    If you want to create a minimal stub model (via docker) as a starting point for your own model just run:
     docker run --rm -it -v "$(pwd)":/app/work threagile/threagile --create-stub-model --output /app/work

    If you want to execute Threagile on a model yaml file (via docker):
     docker run --rm -it -v "$(pwd)":/app/work threagile/threagile --verbose --model /app/work/threagile.yaml --output /app/work

    If you want to run Threagile as a server (REST API) on some port (here 8080):
     docker run --rm -it --shm-size=256m -p 8080:8080 --name threagile-server --mount 'type=volume,src=threagile-storage,dst=/data,readonly=false' threagile/threagile -server 8080

    If you want to find out about the different enum values usable in the model yaml file:
     docker run --rm -it threagile/threagile -list-types

    If you want to use some nice editing help (syntax validation, autocompletion, and live templates) in your favourite IDE:
     docker run --rm -it -v "$(pwd)":/app/work threagile/threagile --create-editing-support --output /app/work

    If you want to list all available model macros (which are macros capable of reading a model yaml file, asking you questions in a wizard-style and then update the model yaml file accordingly):
     docker run --rm -it threagile/threagile -list-model-macros

    If you want to execute a certain model macro on the model yaml file (here the macro add-build-pipeline):
     docker run --rm -it -v "$(pwd)":/app/work threagile/threagile --model /app/work/threagile.yaml --output /app/work --execute-model-macro add-build-pipeline
```

## Releases

The information about releases can be found at [releases page](./docs/releases.md).

## Contribution

You are very welcome to contribute into the project in any way. If you'd like to add new feature or fix the bug in the code base  please follow [contribution guide](./CONTRIBUTING.md).

Otherwise please create GitHub discussion or issue and contributors will find some time to respond.
