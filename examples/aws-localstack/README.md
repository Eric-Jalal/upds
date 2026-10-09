Demo stack planned against LocalStack to produce a real `terraform show -json` plan for the UPDS extractor.

    docker run -d --name localstack -p 4566:4566 localstack/localstack
    tflocal init && tflocal plan -out tf.plan && tflocal show -json tf.plan > plan-create.json
