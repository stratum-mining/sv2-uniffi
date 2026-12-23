package sv2_test

import (
	"bytes"
	"errors"
	"testing"

	"github.com/stratum-mining/sv2-uniffi/go/sv2"
)

const factoryTag = "Sv2/pool/miner/"

func factoryTemplate(future bool, outputsCount uint32, merklePath [][]byte) sv2.NewTemplate {
	template := makeTemplate(future)
	template.CoinbaseTxOutputsCount = outputsCount
	template.MerklePath = merklePath
	return template
}

// factoryLongOutputs is one output too long for a field of 64 KiB.
func factoryLongOutputs() []sv2.TxOutput {
	return []sv2.TxOutput{{Value: satsAvailableInTemplate, ScriptPubkey: repeatedByte(0x00, 70_000)}}
}

func factoryTip(prevHash []byte) *sv2.Sv2ChainTip {
	return &sv2.Sv2ChainTip{PrevHash: prevHash, Nbits: channelsNbits, NtimeStart: channelsNtime}
}

func factoryPrebuilt(message sv2.NewExtendedMiningJob, coinbaseTxPrefix []byte, merklePath [][]byte) sv2.Sv2PrebuiltJob {
	job := prebuiltJob(message, nil)
	if coinbaseTxPrefix != nil {
		job.CoinbaseTxPrefix = coinbaseTxPrefix
	}
	job.MerklePath = merklePath
	return job
}

func isOrigin[V any](origin sv2.Sv2JobOrigin) bool {
	_, ok := origin.(V)
	return ok
}

func TestJobFactory(t *testing.T) {
	check := func(condition bool, what string) {
		t.Helper()
		if !condition {
			t.Fatal(what)
		}
	}
	expect := func(target error, err error, what string) {
		t.Helper()
		if !errors.Is(err, target) {
			t.Fatalf("%s: expected %v, got %v", what, target, err)
		}
	}
	outputs := []sv2.TxOutput{makeTxOutput()}
	noOutputs := []sv2.TxOutput{}
	noPath := [][]byte{}
	shortPath := [][]byte{repeatedByte(0x00, 31)}
	shortPrevHash := prevHashBytes()[:31]
	tip := factoryTip(prevHashBytes())
	template := func(future bool) sv2.NewTemplate { return factoryTemplate(future, 1, noPath) }
	pool, miner := "pool", "miner"
	longTag := string(repeatedByte('p', 80))
	ntime, laterNtime := channelsNtime, channelsNtime+1

	// The tag of the factory and the scriptSig it makes.
	factory := sv2.NewSv2JobFactory(true, &pool, &miner)
	defer factory.Destroy()
	check(bytes.Equal(val(factory.OpPushbytesPoolMinerTag()), append([]byte{byte(len(factoryTag))}, factoryTag...)), "tag push")
	check(val(factory.PoolMinerTagSize()) == 16, "tag size")
	check(val(factory.ScriptSigSize(8, 32)) == 57, "scriptSig size")
	check(val(factory.FitsScriptSigBudget(32)), "a scriptSig within the budget does not fit")
	check(!val(factory.FitsScriptSigBudget(76)), "a scriptSig past the budget fits")
	huge := uint64(1) << 63
	check(val(factory.ScriptSigSize(8, huge)) == huge+25, "scriptSig size of a huge extranonce")
	check(val(factory.ScriptSigSize(huge/2, huge/2)) == huge+17, "scriptSig size of two huge sizes")
	check(!val(factory.FitsScriptSigBudget(huge)), "a scriptSig of a huge extranonce fits")
	untagged := sv2.NewSv2JobFactory(false, nil, nil)
	defer untagged.Destroy()
	check(bytes.Equal(val(untagged.OpPushbytesPoolMinerTag()), []byte("\x06Sv2///")), "tag push without tags")
	longTagged := sv2.NewSv2JobFactory(true, &longTag, nil)
	defer longTagged.Destroy()
	_, err := longTagged.OpPushbytesPoolMinerTag()
	expect(sv2.ErrSv2JobFactoryErrorCoinbaseTxPrefixError, err, "tag longer than one push")

	// A standard job, from a future template and under a chain tip.
	standardPrefix := repeatedByte(0x11, 32)
	standardJob := val(factory.NewStandardJob(1, nil, standardPrefix, template(true), outputs))
	defer standardJob.Destroy()
	check(val(standardJob.GetJobId()) == 1, "the first job of a factory does not have the id 1")
	check(val(standardJob.IsFuture()), "the job of a future template is not a future job")
	check(isOrigin[sv2.Sv2JobOriginNewTemplate](val(standardJob.GetJobOrigin())), "the standard job of a template has another origin")
	check(bytes.Equal(val(standardJob.GetExtranoncePrefix()), standardPrefix), "standard job extranonce prefix")
	check(len(val(standardJob.GetCoinbaseOutputs())) == 2, "standard job coinbase outputs")
	if err := standardJob.Activate(ntime); err != nil {
		t.Fatalf("Activate failed: %v", err)
	}
	isAt := func(ntimeStart *uint32, want uint32) bool { return ntimeStart != nil && *ntimeStart == want }
	check(
		!val(standardJob.IsFuture()) && isAt(val(standardJob.GetNtimeStart()), ntime) && isAt(val(standardJob.GetJobMessage()).NtimeStart, ntime),
		"the standard job was not activated",
	)
	tippedStandardJob := val(factory.NewStandardJob(1, tip, standardPrefix, template(false), outputs))
	defer tippedStandardJob.Destroy()
	check(isAt(val(tippedStandardJob.GetNtimeStart()), ntime), "a standard job does not carry the chain tip's ntime_start")
	check(val(tippedStandardJob.GetJobId()) == 2, "job ids are not sequential")

	// What the factory refuses.
	_, err = factory.NewStandardJob(1, nil, standardPrefix, template(false), outputs)
	expect(sv2.ErrSv2JobFactoryErrorChainTipRequired, err, "template that is not a future one without a chain tip")
	_, err = factory.NewStandardJob(1, factoryTip(shortPrevHash), standardPrefix, template(false), outputs)
	expect(sv2.ErrSv2JobFactoryErrorBadChainTip, err, "chain tip with a short prev_hash")
	_, err = factory.NewStandardJob(1, tip, standardPrefix, template(false), noOutputs)
	expect(sv2.ErrSv2JobFactoryErrorInvalidCoinbaseOutputsSum, err, "outputs that do not add up")
	_, err = factory.NewStandardJob(1, tip, repeatedByte(0x11, 60), template(false), outputs)
	expect(sv2.ErrSv2JobFactoryErrorScriptSigSizeTooLarge, err, "extranonce past the scriptSig budget")
	_, err = factory.NewStandardJob(1, tip, standardPrefix, factoryTemplate(false, 2, noPath), outputs)
	expect(sv2.ErrSv2JobFactoryErrorDeserializeCoinbaseOutputsError, err, "template with fewer outputs than it counts")
	_, err = factory.NewStandardJob(1, tip, standardPrefix, factoryTemplate(false, 1, shortPath), outputs)
	expect(sv2.ErrSv2JobFactoryErrorFailedToConvertMessage, err, "template with a short merkle path hash")

	// An extended job, whose prefix is replaced, and a future one that is activated.
	extendedPrefix := []byte{0x01, 0x02}
	extendedJob := val(factory.NewExtendedJob(1, tip, extendedPrefix, template(false), outputs, 22))
	defer extendedJob.Destroy()
	check(isOrigin[sv2.Sv2JobOriginNewTemplate](val(extendedJob.GetJobOrigin())), "the extended job of a template has another origin")
	check(val(extendedJob.VersionRollingAllowed()), "the extended job does not follow the factory on version rolling")
	check(isAt(val(extendedJob.GetNtimeStart()), ntime), "an extended job does not carry the chain tip's ntime_start")
	check(bytes.Contains(val(extendedJob.GetJobMessage()).CoinbaseTxPrefix, []byte(factoryTag)), "the coinbase does not carry the tag")
	check(bytes.Equal(val(extendedJob.GetExtranoncePrefix()), extendedPrefix), "extended job extranonce prefix")
	if err := extendedJob.SetExtranoncePrefix([]byte{0xaa, 0xbb, 0xcc}); err != nil {
		t.Fatalf("SetExtranoncePrefix failed: %v", err)
	}
	check(bytes.Equal(val(extendedJob.GetExtranoncePrefix()), []byte{0xaa, 0xbb, 0xcc}), "the extranonce prefix was not replaced")
	futureJob := val(factory.NewExtendedJob(1, nil, extendedPrefix, template(true), outputs, 22))
	defer futureJob.Destroy()
	check(val(futureJob.IsFuture()), "the extended job of a future template is not a future job")
	if err := futureJob.Activate(laterNtime); err != nil {
		t.Fatalf("Activate failed: %v", err)
	}
	check(
		!val(futureJob.IsFuture()) && isAt(val(futureJob.GetNtimeStart()), laterNtime) && isAt(val(futureJob.GetJobMessage()).NtimeStart, laterNtime),
		"the extended job was not activated",
	)
	_, err = factory.NewExtendedJob(1, tip, extendedPrefix, template(false), outputs, 60)
	expect(sv2.ErrSv2JobFactoryErrorScriptSigSizeTooLarge, err, "full extranonce past the scriptSig budget")
	_, err = factory.NewExtendedJob(1, tip, extendedPrefix, template(false), factoryLongOutputs(), 22)
	expect(sv2.ErrSv2JobFactoryErrorCoinbaseTxSuffixError, err, "coinbase too long for the job message")

	// The coinbase of a template, for a DeclareMiningJob.
	coinbase := val(factory.NewCoinbaseTxPrefixAndSuffix(template(false), outputs, 22))
	check(
		bytes.Equal(coinbase.CoinbaseTxPrefix, val(extendedJob.GetCoinbaseTxPrefixWithBip141())) &&
			bytes.Equal(coinbase.CoinbaseTxSuffix, val(extendedJob.GetCoinbaseTxSuffixWithBip141())),
		"the coinbase prefix and suffix are not those of the job of the same template",
	)
	_, err = factory.NewCoinbaseTxPrefixAndSuffix(template(false), noOutputs, 22)
	expect(sv2.ErrSv2JobFactoryErrorInvalidCoinbaseOutputsSum, err, "coinbase with outputs that do not add up")

	// A SetCustomMiningJob from a template, and the job a pool builds from it.
	newCustom := func() sv2.SetCustomMiningJob {
		return val(factory.NewCustomJob(1, 7, []byte{0x01, 0x02}, *tip, template(false), outputs, 22))
	}
	custom := newCustom()
	check(
		custom.ChannelId == 1 && custom.RequestId == 7 && bytes.Equal(custom.MiningJobToken, []byte{0x01, 0x02}) &&
			bytes.Equal(custom.PrevHash, prevHashBytes()) && custom.NtimeStart == ntime && custom.Nbits == channelsNbits,
		"the custom job does not carry what it was given",
	)
	wantCoinbasePrefix := append(repeatedByte(0x00, 32), byte(len(factoryTag)))
	wantCoinbasePrefix = append(append(wantCoinbasePrefix, factoryTag...), 22)
	check(
		bytes.Equal(custom.CoinbasePrefix, wantCoinbasePrefix),
		"the coinbase prefix of the custom job is not the template's, the tag and the extranonce push",
	)
	_, err = factory.NewCustomJob(1, 7, repeatedByte(0x00, 256), *tip, template(false), outputs, 22)
	expect(sv2.ErrSv2JobFactoryErrorBadToken, err, "token longer than 255 bytes")
	_, err = factory.NewCustomJob(1, 7, []byte{}, *factoryTip(shortPrevHash), template(false), outputs, 22)
	expect(sv2.ErrSv2JobFactoryErrorBadChainTip, err, "custom job under a chain tip with a short prev_hash")
	_, err = factory.NewCustomJob(1, 7, []byte{}, *tip, template(false), outputs, 60)
	expect(sv2.ErrSv2JobFactoryErrorScriptSigSizeTooLarge, err, "custom job with a full extranonce past the scriptSig budget")
	_, err = factory.NewCustomJob(1, 7, []byte{}, *tip, template(false), noOutputs, 22)
	expect(sv2.ErrSv2JobFactoryErrorInvalidCoinbaseOutputsSum, err, "custom job with outputs that do not add up")
	_, err = factory.NewCustomJob(1, 7, []byte{}, *tip, template(false), factoryLongOutputs(), 22)
	expect(sv2.ErrSv2JobFactoryErrorFailedToSerializeCoinbaseOutputs, err, "custom job with outputs too long for the message")
	customJob := val(untagged.NewExtendedJobFromCustomJob(custom, extendedPrefix, 22))
	defer customJob.Destroy()
	check(isOrigin[sv2.Sv2JobOriginSetCustomMiningJob](val(customJob.GetJobOrigin())), "the job of a custom job has another origin")
	check(
		!val(customJob.IsFuture()) && isAt(val(customJob.GetNtimeStart()), ntime),
		"the job of a custom job does not carry its ntime_start",
	)
	check(!val(customJob.VersionRollingAllowed()), "the job of a custom job does not follow the factory on version rolling")
	check(len(val(customJob.GetCoinbaseOutputs())) == 2, "custom job coinbase outputs")
	_, err = untagged.NewExtendedJobFromCustomJob(custom, extendedPrefix, 60)
	expect(sv2.ErrSv2JobFactoryErrorScriptSigSizeTooLarge, err, "custom job whose coinbase prefix and extranonce pass the scriptSig budget")
	custom.CoinbaseTxOutputs = []byte{0xff}
	_, err = untagged.NewExtendedJobFromCustomJob(custom, extendedPrefix, 22)
	expect(sv2.ErrSv2JobFactoryErrorDeserializeCoinbaseOutputsError, err, "custom job whose outputs are not outputs")
	custom.PrevHash = shortPrevHash
	_, err = untagged.NewExtendedJobFromCustomJob(custom, extendedPrefix, 22)
	expect(sv2.ErrSv2JobFactoryErrorFailedToConvertMessage, err, "custom job with a short prev_hash")
	custom = newCustom()

	// A job from prebuilt bytes.
	message := val(extendedJob.GetJobMessage())
	prebuilt := val(factory.NewExtendedJobFromPrebuiltJob(1, extendedPrefix, factoryPrebuilt(message, nil, noPath), 22))
	defer prebuilt.Destroy()
	check(isOrigin[sv2.Sv2JobOriginPrebuilt](val(prebuilt.GetJobOrigin())), "the job of a prebuilt job has another origin")
	check(val(prebuilt.IsFuture()), "a prebuilt job without an ntime_start is not a future job")
	check(len(val(prebuilt.GetCoinbaseOutputs())) == 0, "a prebuilt job has coinbase outputs")
	check(
		bytes.Equal(val(prebuilt.GetCoinbaseTxPrefixWithBip141()), message.CoinbaseTxPrefix),
		"the bytes of a prebuilt job were not kept as given",
	)
	// A size no allocation can have is refused, where the crate would allocate it.
	_, err = factory.NewExtendedJobFromPrebuiltJob(1, extendedPrefix, factoryPrebuilt(message, nil, noPath), 1<<63)
	expect(sv2.ErrSv2JobFactoryErrorScriptSigSizeTooLarge, err, "prebuilt job with a full extranonce size no allocation has")
	_, err = factory.NewExtendedJobFromPrebuiltJob(1, extendedPrefix, factoryPrebuilt(message, []byte{0x00}, noPath), 22)
	expect(sv2.ErrSv2JobFactoryErrorInvalidPrebuiltCoinbase, err, "prebuilt bytes that are not a coinbase")
	_, err = factory.NewExtendedJobFromPrebuiltJob(1, extendedPrefix, factoryPrebuilt(message, nil, shortPath), 22)
	expect(sv2.ErrSv2JobFactoryErrorBadPrebuiltJob, err, "prebuilt job with a short merkle path hash")

	// Jobs built from their parts.
	fromTemplate := val(sv2.Sv2ExtendedJobFromTemplate(
		template(false), extendedPrefix, outputs,
		val(extendedJob.GetCoinbaseTxPrefixWithBip141()), val(extendedJob.GetCoinbaseTxSuffixWithBip141()), message,
	))
	defer fromTemplate.Destroy()
	check(
		val(fromTemplate.GetJobId()) == val(extendedJob.GetJobId()) &&
			len(val(fromTemplate.GetCoinbaseOutputs())) == 2 &&
			bytes.Equal(val(fromTemplate.GetExtranoncePrefix()), extendedPrefix) &&
			bytes.Equal(val(fromTemplate.GetCoinbaseTxPrefixWithBip141()), val(extendedJob.GetCoinbaseTxPrefixWithBip141())) &&
			isOrigin[sv2.Sv2JobOriginNewTemplate](val(fromTemplate.GetJobOrigin())),
		"an extended job built from its parts does not carry them",
	)
	_, err = sv2.Sv2ExtendedJobFromTemplate(factoryTemplate(false, 2, noPath), extendedPrefix, outputs, []byte{}, []byte{}, message)
	expect(sv2.ErrSv2ExtendedJobErrorFailedToDeserializeCoinbaseOutputs, err, "extended job from a template with fewer outputs than it counts")
	_, err = sv2.Sv2ExtendedJobFromTemplate(factoryTemplate(false, 1, shortPath), extendedPrefix, outputs, []byte{}, []byte{}, message)
	expect(sv2.ErrSv2ExtendedJobErrorFailedToConvertMessage, err, "extended job from a template with a short merkle path hash")
	fromCustom := val(sv2.Sv2ExtendedJobFromCustomJob(custom, extendedPrefix, outputs, []byte{0x01}, []byte{0x02}, val(customJob.GetJobMessage())))
	defer fromCustom.Destroy()
	check(
		isOrigin[sv2.Sv2JobOriginSetCustomMiningJob](val(fromCustom.GetJobOrigin())) &&
			len(val(fromCustom.GetCoinbaseOutputs())) == 1 &&
			bytes.Equal(val(fromCustom.GetCoinbaseTxPrefixWithBip141()), []byte{0x01}) &&
			bytes.Equal(val(fromCustom.GetCoinbaseTxSuffixWithBip141()), []byte{0x02}),
		"an extended job built from a custom job and its parts does not carry them",
	)
	custom.PrevHash = shortPrevHash
	_, err = sv2.Sv2ExtendedJobFromCustomJob(custom, extendedPrefix, outputs, []byte{}, []byte{}, message)
	expect(sv2.ErrSv2ExtendedJobErrorFailedToConvertMessage, err, "extended job from a custom job with a short prev_hash")
	fromPrebuilt := val(sv2.Sv2ExtendedJobFromPrebuiltJob(extendedPrefix, val(prebuilt.GetJobMessage())))
	defer fromPrebuilt.Destroy()
	check(
		isOrigin[sv2.Sv2JobOriginPrebuilt](val(fromPrebuilt.GetJobOrigin())) &&
			len(val(fromPrebuilt.GetCoinbaseOutputs())) == 0 &&
			bytes.Equal(val(fromPrebuilt.GetCoinbaseTxPrefixWithBip141()), message.CoinbaseTxPrefix) &&
			bytes.Equal(val(fromPrebuilt.GetCoinbaseTxSuffixWithBip141()), message.CoinbaseTxSuffix),
		"an extended job built from a prebuilt message does not carry its bytes",
	)
	message.MerklePath = shortPath
	_, err = sv2.Sv2ExtendedJobFromPrebuiltJob(extendedPrefix, message)
	expect(sv2.ErrSv2ExtendedJobErrorFailedToConvertMessage, err, "extended job from a message with a short merkle path hash")
	standardFromTemplate := val(sv2.Sv2StandardJobFromTemplate(
		template(true), standardPrefix, outputs,
		val(standardJob.GetCoinbaseTxPrefix()), val(standardJob.GetCoinbaseTxSuffix()), val(standardJob.GetJobMessage()),
	))
	defer standardFromTemplate.Destroy()
	check(
		bytes.Equal(val(standardFromTemplate.GetMerkleRoot()), val(standardJob.GetMerkleRoot())) &&
			val(standardFromTemplate.GetJobId()) == val(standardJob.GetJobId()) &&
			len(val(standardFromTemplate.GetCoinbaseOutputs())) == 2 &&
			bytes.Equal(val(standardFromTemplate.GetCoinbaseTxPrefix()), val(standardJob.GetCoinbaseTxPrefix())),
		"a standard job built from its parts does not carry them",
	)
	_, err = sv2.Sv2StandardJobFromTemplate(factoryTemplate(true, 2, noPath), standardPrefix, outputs, []byte{}, []byte{}, val(standardJob.GetJobMessage()))
	expect(sv2.ErrSv2StandardJobErrorFailedToDeserializeCoinbaseOutputs, err, "standard job from a template with fewer outputs than it counts")
	standardMessage := val(standardJob.GetJobMessage())
	standardMessage.MerkleRoot = repeatedByte(0x00, 31)
	_, err = sv2.Sv2StandardJobFromTemplate(template(true), standardPrefix, outputs, []byte{}, []byte{}, standardMessage)
	expect(sv2.ErrSv2StandardJobErrorFailedToConvertMessage, err, "standard job from a message with a short merkle root")

	// A channel takes a job a factory built.
	extendedAllocator := val(sv2.NewSv2ExtranonceAllocator([]byte{0xff}, 22, 256, 0, testSeed(t)))
	defer extendedAllocator.Destroy()
	standardAllocator := val(sv2.NewSv2ExtranonceAllocator([]byte{0xff}, 32, 256, 0, testSeed(t)))
	defer standardAllocator.Destroy()
	maxPastJobs := uint32(4)
	extendedChannel := func(prefix *sv2.Sv2ExtranoncePrefix) (*sv2.Sv2ExtendedChannelServer, error) {
		return sv2.NewSv2ExtendedChannelServer(1, "test", prefix, channelsMaxTarget(), 10_000.0, true, 20, 2, 1.0, "test", &maxPastJobs)
	}
	activeID := func(job interface{ GetJobId() (uint32, error) }) uint32 { return val(job.GetJobId()) }
	channelPrefix := val(extendedAllocator.AllocateExtended(20))
	defer channelPrefix.Destroy()
	channel := val(extendedChannel(channelPrefix))
	defer channel.Destroy()
	check(val(channel.GetActiveJob()) == nil, "a new extended channel has an active job")
	groupJob := val(factory.NewExtendedJob(9, tip, []byte{}, template(false), outputs, 22))
	defer groupJob.Destroy()
	if err := channel.OnGroupChannelJob(groupJob); err != nil {
		t.Fatalf("OnGroupChannelJob failed: %v", err)
	}
	taken := val(some(channel.GetActiveJob()))
	defer taken.Destroy()
	check(
		activeID(taken) == activeID(groupJob) && bytes.Equal(val(taken.GetExtranoncePrefix()), val(channel.GetExtranoncePrefix())),
		"the extended channel did not take the job of a factory",
	)
	if err := channel.OnGroupChannelJob(futureJob); err != nil {
		t.Fatalf("OnGroupChannelJob failed: %v", err)
	}
	activated := val(some(channel.GetActiveJob()))
	defer activated.Destroy()
	check(activeID(activated) == activeID(futureJob), "the extended channel did not take a job activated outside of it")
	expect(sv2.ErrSv2ServerExtendedChannelErrorInvalidJobOrigin, channel.OnGroupChannelJob(customJob), "job of a custom job handed over as a group job")
	standardChannelPrefix := val(standardAllocator.AllocateStandard())
	defer standardChannelPrefix.Destroy()
	standard := val(sv2.NewSv2StandardChannelServer(2, "test", standardChannelPrefix, channelsMaxTarget(), 10_000.0, 2, 1.0, "test", &maxPastJobs))
	defer standard.Destroy()
	check(val(standard.GetActiveJob()) == nil, "a new standard channel has an active job")
	wideGroupJob := val(factory.NewExtendedJob(9, tip, []byte{}, template(false), outputs, 32))
	defer wideGroupJob.Destroy()
	if err := standard.OnGroupChannelJob(wideGroupJob); err != nil {
		t.Fatalf("standard OnGroupChannelJob failed: %v", err)
	}
	standardTaken := val(some(standard.GetActiveJob()))
	defer standardTaken.Destroy()
	check(activeID(standardTaken) == activeID(wideGroupJob), "the standard channel did not take the job of a factory")

	// An allocated prefix, before and after it is converted.
	allocated := val(extendedAllocator.AllocateExtended(20))
	defer allocated.Destroy()
	local := val(allocated.AsBytes())
	withUpstream := append([]byte{0xaa}, local...)
	_, err = allocated.HoldsAllocatorSlot()
	expect(sv2.ErrSv2ExtranonceAllocatorErrorPrefixIsAllocated, err, "holds_allocator_slot on an allocated prefix")
	expect(sv2.ErrSv2ExtranonceAllocatorErrorPrefixIsAllocated, allocated.SetUpstreamPrefix([]byte{0xaa}), "set_upstream_prefix on an allocated prefix")
	allocatedCount := val(extendedAllocator.AllocatedCount())
	if err := allocated.ConvertToExtranoncePrefix(); err != nil {
		t.Fatalf("ConvertToExtranoncePrefix failed: %v", err)
	}
	check(
		bytes.Equal(val(allocated.AsBytes()), local) && val(extendedAllocator.AllocatedCount()) == allocatedCount,
		"the conversion changed the prefix or its slot",
	)
	check(val(allocated.HoldsAllocatorSlot()), "a converted prefix does not hold its slot")
	expect(sv2.ErrSv2ExtranonceAllocatorErrorPrefixNotAllocated, allocated.ConvertToExtranoncePrefix(), "converting a prefix twice")
	if err := allocated.SetUpstreamPrefix([]byte{0xaa}); err != nil {
		t.Fatalf("SetUpstreamPrefix failed: %v", err)
	}
	check(
		bytes.Equal(val(allocated.AsBytes()), withUpstream) && val(allocated.UpstreamPrefixLen()) == 1,
		"the upstream prefix was not put in front of the local bytes",
	)
	expect(
		sv2.ErrSv2ExtranonceAllocatorErrorExceedsMaxLength, allocated.SetUpstreamPrefix(repeatedByte(0xaa, 32)),
		"upstream prefix that makes the prefix longer than 32 bytes",
	)
	check(bytes.Equal(val(allocated.AsBytes()), withUpstream), "a refused upstream prefix changed the prefix")
	_, err = extendedChannel(allocated)
	expect(sv2.ErrSv2ServerExtendedChannelErrorFailedToConsumeExtranoncePrefix, err, "server channel with a converted prefix")
	client := val(sv2.NewSv2ExtendedChannelClient(1, "miner", allocated, channelsMaxTarget(), 1.0, true, 4, nil))
	defer client.Destroy()
	check(bytes.Equal(val(client.GetExtranoncePrefix()), withUpstream), "a client channel did not take a converted prefix")
	expect(sv2.ErrSv2ExtranonceAllocatorErrorPrefixAlreadyConsumed, allocated.ConvertToExtranoncePrefix(), "converting a prefix a channel took")
	_, err = allocated.HoldsAllocatorSlot()
	expect(sv2.ErrSv2ExtranonceAllocatorErrorPrefixAlreadyConsumed, err, "holds_allocator_slot on a prefix a channel took")
	expect(sv2.ErrSv2ExtranonceAllocatorErrorPrefixAlreadyConsumed, allocated.SetUpstreamPrefix([]byte{0xaa}), "set_upstream_prefix on a prefix a channel took")

	// A converted prefix whose allocator is gone.
	orphanAllocator := val(sv2.NewSv2ExtranonceAllocator([]byte{0xff}, 22, 256, 0, testSeed(t)))
	orphan := val(orphanAllocator.AllocateExtended(20))
	defer orphan.Destroy()
	if err := orphan.ConvertToExtranoncePrefix(); err != nil {
		t.Fatalf("ConvertToExtranoncePrefix failed: %v", err)
	}
	check(val(orphan.HoldsAllocatorSlot()), "a converted prefix does not hold its slot")
	orphanAllocator.Destroy()
	check(!val(orphan.HoldsAllocatorSlot()), "a prefix holds a slot in an allocator that is gone")

	// A prefix from the wire.
	wire := val(sv2.Sv2ExtranoncePrefixFromWire([]byte{0x01, 0x02}))
	defer wire.Destroy()
	check(!val(wire.HoldsAllocatorSlot()), "a prefix from the wire holds a slot")
	expect(sv2.ErrSv2ExtranonceAllocatorErrorPrefixNotAllocated, wire.ConvertToExtranoncePrefix(), "converting a prefix from the wire")
	if err := wire.SetUpstreamPrefix([]byte{0x09}); err != nil {
		t.Fatalf("SetUpstreamPrefix failed: %v", err)
	}
	check(
		bytes.Equal(val(wire.AsBytes()), []byte{0x09}) && val(wire.UpstreamPrefixLen()) == 1,
		"a prefix from the wire was not replaced as a whole",
	)
	expect(sv2.ErrSv2ExtranonceAllocatorErrorExceedsMaxLength, wire.SetUpstreamPrefix(repeatedByte(0x09, 33)), "upstream prefix longer than 32 bytes")
}
