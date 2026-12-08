# GitHub upload and release checklist

Default to a **private** repository. The case is coursework and includes third-party materials; do not publish the assignment, solution or full report before instructor/institutional permission. Do not publish personal information, identifiers, raw traffic, disk images, credentials, or unverified executables.

The `.gitignore` excludes `private/`, `evidence/`, `results/`, local environments, generated images, reports, archive and capture files. Git ignore is not a security boundary: review the staging area before committing. Never force-add these materials. A report may be kept in `private/` for local review. Do not commit third-party evidence or images without explicit redistribution rights.

Create an empty private GitHub repository named `rhino-hunt-forensics` (no generated README). In PowerShell, open the extracted project directory and run:

```powershell
git init -b main
git add .
git status --short
git diff --cached --stat
```

Only after checking the staged files, commit and push (replace `YOUR-USERNAME` with your GitHub username):

```powershell
git commit -m "Add offline forensic case reproduction toolkit"
git remote add origin https://github.com/YOUR-USERNAME/rhino-hunt-forensics.git
git push -u origin main
```

Use GitHub's normal authentication flow. Do not put tokens or passwords in files or commands shared with others. No repository has been created remotely by this package. No license has been selected; decide licensing only after confirming you have the rights to the material.
