// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package k8sTest

import (
	"fmt"

	. "github.com/onsi/gomega"
	v1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	cilium_v2 "github.com/cilium/cilium/pkg/k8s/apis/cilium.io/v2"
	"github.com/cilium/cilium/pkg/time"
	. "github.com/cilium/cilium/test/ginkgo-ext"
	ginkgoext "github.com/cilium/cilium/test/ginkgo-ext"
	"github.com/cilium/cilium/test/helpers"
)

// The 5.4 CI job is intended to catch BPF complexity regressions and as such
// doesn't need to execute this test suite.
var _ = SkipDescribeIf(func() bool { return helpers.RunsOn54Kernel() }, "K8sCiliumEndpointLifecycleTest (K8sAgentPolicyTest)", func() {
	var (
		kubectl          *helpers.Kubectl
		ciliumFilename   string
		namespaceForTest string
		podYAML          string
	)

	BeforeAll(func() {
		kubectl = helpers.CreateKubectl(helpers.K8s1VMName(), logger)
		ciliumFilename = helpers.TimestampFilename("cilium.yaml")
		DeployCiliumOptionsAndDNS(kubectl, ciliumFilename, map[string]string{})

		namespaceForTest = helpers.GenerateNamespaceForTest("")
		kubectl.NamespaceDelete(namespaceForTest)
		kubectl.NamespaceCreate(namespaceForTest).ExpectSuccess()

		// StatefulSets tax the endpoint management code the most.
		podYAML = helpers.ManifestGet(kubectl.BasePath(), "demo-stateful-set.yaml")

	})

	AfterAll(func() {
		_ = kubectl.Delete(podYAML)
		ExpectAllPodsTerminated(kubectl)
	})

	BeforeEach(func() {
		kubectl.Apply(helpers.ApplyOptions{FilePath: podYAML, Namespace: namespaceForTest}).ExpectSuccess("could not create pod")
		err := kubectl.WaitforNPodsRunning(namespaceForTest, "-l name=app1-stateful-set", 1, helpers.HelperTimeout)
		Expect(err).Should(BeNil())
	})

	JustAfterEach(func() {
		kubectl.ValidateNoErrorsInLogs(CurrentGinkgoTestDescription().Duration)
		kubectl.CollectFeatures()
	})

	AfterAll(func() {
		UninstallCiliumFromManifest(kubectl, ciliumFilename)
		kubectl.NamespaceDelete(namespaceForTest)
		kubectl.CloseSSHClient()
	})

	AfterFailed(func() {
		res := kubectl.Get(namespaceForTest, "ciliumendpoints")
		ginkgoext.GinkgoPrint(res.GetDebugMessage())
	})

	// Validate that all pods have a matching CEP
	checkCEPs := func(g Gomega) {
		By("Ensuring every pod and CEP match")
		var podList v1.PodList
		kubectl.GetPods(namespaceForTest, "-l name=app1-stateful-set").Unmarshal(&podList)
		g.Expect(podList.Items).NotTo(BeEmpty())

		var cepList cilium_v2.CiliumEndpointList
		kubectl.Get(namespaceForTest, "ciliumendpoints").Unmarshal(&cepList)
		g.Expect(cepList.Items).NotTo(BeEmpty())

		pods := map[string]*v1.Pod{}
		ceps := map[string]*cilium_v2.CiliumEndpoint{}

		for _, pod := range podList.Items {
			pods[pod.Name] = &pod
		}
		for _, cep := range cepList.Items {
			ceps[cep.Name] = &cep
		}

		g.Expect(pods).NotTo(BeEmpty(), "No pods are scheduled")
		g.Expect(ceps).To(HaveLen(len(pods)), "every Pod should have one CiliumEndpoint")

		// ensure that pods and CEPs match
		for name, cep := range ceps {
			g.Expect(cep.OwnerReferences).To(HaveLen(1))
			ownerRef := cep.OwnerReferences[0]
			g.Expect(pods).To(HaveKey(ownerRef.Name))
			pod := pods[ownerRef.Name]
			g.Expect(ownerRef).To(Equal(metav1.OwnerReference{
				APIVersion: pod.APIVersion,
				Kind:       pod.Kind,
				Name:       pod.Name,
				UID:        pod.UID,
			}), "CEP %s should have a matching Pod owner reference", name)
		}
	}

	Context("Checks that endpoints reflect pods", func() {
		SetDefaultEventuallyPollingInterval(2 * time.Second)
		SetDefaultEventuallyTimeout(10 * time.Second)

		It("Checks that endpoints are deleted when pods are deleted", func() {
			Eventually(checkCEPs).Should(Succeed())

			By("Deleting a pod, and ensuring CEPs are deleted")

			kubectl.DeleteResource("statefulset", fmt.Sprintf("-n %s app1-stateful-set", namespaceForTest)).ExpectSuccess()

			Eventually(func(g Gomega) {
				var cepList cilium_v2.CiliumEndpointList
				res := kubectl.Get(namespaceForTest, "ciliumendpoints")
				g.Expect(res).To(helpers.CMDSuccess())
				err := res.Unmarshal(&cepList)
				g.Expect(err).NotTo(HaveOccurred())
				g.Expect(cepList.Items).To(BeEmpty())
			}).WithTimeout(10 * time.Second).Should(Succeed())
		})

		It("Checks that endpoints are garbage collected when orphaned", func() {
			Eventually(checkCEPs).Should(Succeed())

			var podList v1.PodList
			kubectl.GetPods(namespaceForTest, "-l name=app1-stateful-set").Unmarshal(&podList)
			Expect(podList.Items).NotTo(BeEmpty())
			podName := podList.Items[0].Name
			By("Force-deleting pod %s with --cascade=orphan", podName)
			kubectl.DeleteResource("pod", fmt.Sprintf("-n %s %s --cascade=orphan", namespaceForTest, podName)).ExpectSuccess()

			// The CEP will not be immediately cleaned up.
			// This may take up to 30 seconds for the garbage collector to run.
			Eventually(checkCEPs).WithTimeout(45 * time.Second).Should(Succeed())
		})
	})
})
