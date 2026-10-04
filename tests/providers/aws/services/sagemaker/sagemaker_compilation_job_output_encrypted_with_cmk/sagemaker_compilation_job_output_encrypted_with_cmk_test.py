from unittest import mock
from uuid import uuid4

from prowler.providers.aws.services.sagemaker.sagemaker_service import CompilationJob
from tests.providers.aws.utils import (
    AWS_ACCOUNT_NUMBER,
    AWS_REGION_EU_WEST_1,
    AWS_REGION_US_EAST_1,
    set_mocked_aws_provider,
)

test_compilation_job = "test-compilation-job"
test_compilation_job_arn = f"arn:aws:sagemaker:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:compilation-job/{test_compilation_job}"
kms_key_arn = f"arn:aws:kms:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:key/{uuid4()}"

CHECK_MODULE = "prowler.providers.aws.services.sagemaker.sagemaker_compilation_job_output_encrypted_with_cmk.sagemaker_compilation_job_output_encrypted_with_cmk"


def _sagemaker_client(compilation_jobs=None, list_failed_regions=None):
    sagemaker_client = mock.MagicMock()
    sagemaker_client.audited_partition = "aws"
    sagemaker_client.audited_account = AWS_ACCOUNT_NUMBER
    sagemaker_client.sagemaker_compilation_jobs = compilation_jobs or []
    sagemaker_client.compilation_jobs_list_failed_regions = list_failed_regions or set()
    return sagemaker_client


def _execute(sagemaker_client):
    aws_provider = set_mocked_aws_provider([AWS_REGION_EU_WEST_1])
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=aws_provider,
        ),
        mock.patch(f"{CHECK_MODULE}.sagemaker_client", sagemaker_client),
    ):
        from prowler.providers.aws.services.sagemaker.sagemaker_compilation_job_output_encrypted_with_cmk.sagemaker_compilation_job_output_encrypted_with_cmk import (
            sagemaker_compilation_job_output_encrypted_with_cmk,
        )

        return sagemaker_compilation_job_output_encrypted_with_cmk().execute()


def _job(**kwargs):
    return CompilationJob(
        name=test_compilation_job,
        arn=test_compilation_job_arn,
        region=AWS_REGION_EU_WEST_1,
        **kwargs,
    )


class Test_sagemaker_compilation_job_output_encrypted_with_cmk:
    def test_no_compilation_jobs(self):
        assert _execute(_sagemaker_client()) == []

    def test_output_encrypted_with_cmk_key_arn(self):
        result = _execute(_sagemaker_client([_job(output_kms_key_id=kms_key_arn)]))

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert (
            result[0].status_extended
            == f"SageMaker compilation job {test_compilation_job} encrypts its output with the customer-managed KMS key {kms_key_arn}."
        )
        assert result[0].resource_id == test_compilation_job
        assert result[0].resource_arn == test_compilation_job_arn
        assert result[0].region == AWS_REGION_EU_WEST_1

    def test_output_encrypted_with_customer_alias(self):
        result = _execute(
            _sagemaker_client([_job(output_kms_key_id="alias/ml-artifacts")])
        )

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_output_without_kms_key(self):
        result = _execute(_sagemaker_client([_job(output_kms_key_id=None)]))

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert (
            result[0].status_extended
            == f"SageMaker compilation job {test_compilation_job} does not encrypt its output with a customer-managed KMS key."
        )
        assert result[0].resource_id == test_compilation_job
        assert result[0].resource_arn == test_compilation_job_arn

    def test_output_encrypted_with_aws_managed_alias(self):
        result = _execute(_sagemaker_client([_job(output_kms_key_id="alias/aws/s3")]))

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "AWS-managed key alias/aws/s3" in result[0].status_extended

    def test_output_encrypted_with_aws_managed_alias_arn(self):
        alias_arn = (
            f"arn:aws:kms:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:alias/aws/s3"
        )
        result = _execute(_sagemaker_client([_job(output_kms_key_id=alias_arn)]))

        assert len(result) == 1
        assert result[0].status == "FAIL"

    def test_describe_failed_is_manual(self):
        result = _execute(
            _sagemaker_client([_job(detail_fetch_error="AccessDeniedException")])
        )

        assert len(result) == 1
        assert result[0].status == "MANUAL"
        assert (
            result[0].status_extended
            == f"SageMaker compilation job {test_compilation_job} could not be described (AccessDeniedException); output encryption cannot be verified."
        )
        assert result[0].resource_arn == test_compilation_job_arn

    def test_list_failed_region_is_manual(self):
        result = _execute(_sagemaker_client(list_failed_regions={AWS_REGION_US_EAST_1}))

        assert len(result) == 1
        assert result[0].status == "MANUAL"
        assert result[0].region == AWS_REGION_US_EAST_1
        assert result[0].resource_id == "sagemaker-compilation-jobs"
        assert (
            result[0].resource_arn
            == f"arn:aws:sagemaker:{AWS_REGION_US_EAST_1}:{AWS_ACCOUNT_NUMBER}:compilation-job"
        )
        assert (
            result[0].status_extended
            == f"SageMaker compilation jobs could not be listed in region {AWS_REGION_US_EAST_1}; output encryption cannot be verified."
        )

    def test_multiple_jobs_reported_independently(self):
        unencrypted_name = "unencrypted-job"
        unencrypted_arn = f"arn:aws:sagemaker:{AWS_REGION_EU_WEST_1}:{AWS_ACCOUNT_NUMBER}:compilation-job/{unencrypted_name}"
        result = _execute(
            _sagemaker_client(
                [
                    _job(output_kms_key_id=kms_key_arn),
                    CompilationJob(
                        name=unencrypted_name,
                        arn=unencrypted_arn,
                        region=AWS_REGION_EU_WEST_1,
                    ),
                ]
            )
        )

        assert len(result) == 2
        statuses = {report.resource_arn: report.status for report in result}
        assert statuses == {
            test_compilation_job_arn: "PASS",
            unencrypted_arn: "FAIL",
        }
