from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.sagemaker.sagemaker_client import sagemaker_client


def _is_aws_managed_key(kms_key_id: str) -> bool:
    """Return True when a KMS key reference is an AWS-managed key alias.

    AWS-managed keys can only be referenced by alias (``alias/aws/<service>``)
    or alias ARN; a bare key ID or key ARN cannot be told apart from a
    customer-managed key without a KMS call, so those are treated as
    customer-managed.

    Args:
        kms_key_id: The ``KmsKeyId`` value from the compilation job.

    Returns:
        True if the value references an ``alias/aws/`` alias.
    """
    return kms_key_id.startswith("alias/aws/") or ":alias/aws/" in kms_key_id


class sagemaker_compilation_job_output_encrypted_with_cmk(Check):
    """Ensure SageMaker compilation job outputs use a customer-managed KMS key.

    Compilation jobs write the compiled model artifact to S3. When
    ``OutputConfig.KmsKeyId`` is unset, SageMaker encrypts it with the
    AWS-managed S3 key, whose key policy and rotation the account owner
    cannot control.

    - PASS: ``KmsKeyId`` references a customer-managed key.
    - FAIL: ``KmsKeyId`` is absent, or references an AWS-managed alias.
    - MANUAL: ``DescribeCompilationJob`` failed for the job, or
      ``ListCompilationJobs`` failed for a region, so encryption is unknown.
    """

    def execute(self) -> list[Check_Report_AWS]:
        """Execute the SageMaker compilation job output CMK encryption check.

        Returns:
            One report per compilation job in the inventory, plus one MANUAL
            report per region where ``ListCompilationJobs`` failed.
        """
        findings = []

        # A failed ListCompilationJobs call must not look like an empty region.
        for region in sorted(sagemaker_client.compilation_jobs_list_failed_regions):
            report = Check_Report_AWS(metadata=self.metadata(), resource={})
            report.region = region
            report.resource_id = "sagemaker-compilation-jobs"
            report.resource_arn = (
                f"arn:{sagemaker_client.audited_partition}:sagemaker:{region}:"
                f"{sagemaker_client.audited_account}:compilation-job"
            )
            report.status = "MANUAL"
            report.status_extended = (
                f"SageMaker compilation jobs could not be listed in region {region}; "
                "output encryption cannot be verified."
            )
            findings.append(report)

        for compilation_job in sagemaker_client.sagemaker_compilation_jobs:
            report = Check_Report_AWS(
                metadata=self.metadata(), resource=compilation_job
            )
            if compilation_job.detail_fetch_error:
                report.status = "MANUAL"
                report.status_extended = (
                    f"SageMaker compilation job {compilation_job.name} could not be "
                    f"described ({compilation_job.detail_fetch_error}); output "
                    "encryption cannot be verified."
                )
            elif not compilation_job.output_kms_key_id:
                report.status = "FAIL"
                report.status_extended = (
                    f"SageMaker compilation job {compilation_job.name} does not "
                    "encrypt its output with a customer-managed KMS key."
                )
            elif _is_aws_managed_key(compilation_job.output_kms_key_id):
                report.status = "FAIL"
                report.status_extended = (
                    f"SageMaker compilation job {compilation_job.name} encrypts its "
                    f"output with the AWS-managed key {compilation_job.output_kms_key_id} "
                    "instead of a customer-managed KMS key."
                )
            else:
                report.status = "PASS"
                report.status_extended = (
                    f"SageMaker compilation job {compilation_job.name} encrypts its "
                    f"output with the customer-managed KMS key "
                    f"{compilation_job.output_kms_key_id}."
                )
            findings.append(report)

        return findings
