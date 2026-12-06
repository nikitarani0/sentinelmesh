#!/bin/bash
set -e
gcloud run deploy sentinelmesh-voice \
  --source=. \
  --project=sentinelmesh-cp-dev \
  --region=us-central1 \
  --allow-unauthenticated \
  --service-account=agent-runtime@sentinelmesh-cp-dev.iam.gserviceaccount.com \
  --env-vars-file=env.yaml \
  --timeout=3600 \
  --session-affinity \
  --memory=1Gi \
  --min-instances=0 \
  --max-instances=2
