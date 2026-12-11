## Features

### Helm chart

- Add the `kms.regionRole` value (`leader` or `follower`, rendered as `KMS_REGION_ROLE`) for a multi-region active-active
  deployment. It is empty by default (single region, the rendered Deployment is unchanged). The chart refuses any other
  value, and `follower` on the `sqlite` and `redis-findex` backends ([#1662](https://github.com/Cosmian/kms/issues/1662)).
- Add example values for a leader and a follower region in `charts/cosmian-kms/examples/multi-region/`: PostgreSQL URL
  from a Secret, two replicas, a `PodDisruptionBudget` and a soft `topologySpreadConstraints` over the zones. See
  [Kubernetes — Helm Chart Deployment](../documentation/docs/integrations/kubernetes/helm.md#multi-region-active-active).
- Add `mise run test:k8s:multi-region`, run in CI (non-FIPS) by the `helm-multi-region` job of `packaging-kubernetes.yml`:
  the chart is deployed as a leader and a follower on two kind clusters against two pgEdge/Spock nodes; a key created in
  one region is readable in the other, and CRL generation answers HTTP 422 on the follower.

---

Closes #1662
