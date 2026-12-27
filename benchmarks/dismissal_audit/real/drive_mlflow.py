"""Driver: the attacker controls the name of the image pushed to ECR."""
from standalone import load

sagemaker = load("mlflow/sagemaker/__init__.py", "sagemaker_module", stub=["mlflow"])


def view(value):
    return sagemaker.push_image_to_ecr(value)
