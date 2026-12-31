# Security policy

## A bug in Holy.sys itself

Please use **Security > Report a vulnerability** in this repository instead of a public issue.
This is a hobby project, so an answer can take a few days.

## A bug you found with Holy.sys

Report it to the vendor of the driver first. Holy.sys suggests a contact and prepares the report.
Please do not post details of unfixed vulnerabilities in issues, discussions or pull requests here.

## How Holy.sys treats your PC

- Drivers are only read on your own Windows, they are started in the test VM and nowhere else
- The test VM has no network
- Missing tools are only downloaded after you agree, from fixed addresses, and are verified by checksum. The checksum comes from the same provider, so it protects against damaged files, not against a compromised provider
- `vm/agent.exe` refuses to run outside the test VM
- `vm/holycov.sys` is self-signed and only meant for the test VM. Never install it on a real PC
