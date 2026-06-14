$files = git status --short --untracked-files=all | ForEach-Object {
    $_ -replace '^\?\? ', '' -replace '^ M ', ''
}

foreach ($f in $files) {
    $f = $f.Trim()
    if ([string]::IsNullOrWhiteSpace($f)) { continue }
    git add -- $f
    if ($f -eq 'README.md') {
        git commit -m 'Update README with backend .env path'
    } elseif ($f -eq '.gitignore') {
        git commit -m 'Add .gitignore to ignore node_modules and environment files'
    } else {
        git commit -m "Add $f"
    }
}
