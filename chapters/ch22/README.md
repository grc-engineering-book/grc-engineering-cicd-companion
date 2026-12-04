# Chapter 22: Terraform pipelines

This folder is laid out like the root of the `claims-platform`
repository the chapter describes:

    infra/        Terraform root module (S3 backend, native locking)
    iam/          OIDC trust policies for the plan and apply roles
    workflows/    terraform-plan.yml, terraform-apply.yml,
                  terraform-drift.yml (copy to .github/workflows/)
    plan_summary.py
    local-demo/   offline module using terraform_data, used to produce
                  fixtures/plan_local.json with OpenTofu

In the real repository, copy `chapters/ch15/policy/terraform` to
`policy/terraform` so the plan workflow's Conftest step finds it.

`infra/` cannot be planned without AWS credentials. CI in this
companion repository runs `init -backend=false`, `validate` and
`fmt -check` on it.
