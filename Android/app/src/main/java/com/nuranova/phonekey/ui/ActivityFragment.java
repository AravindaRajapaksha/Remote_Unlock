package com.nuranova.phonekey.ui;

import android.app.AlertDialog;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.view.ViewGroup;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.content.ContextCompat;
import androidx.fragment.app.Fragment;
import androidx.recyclerview.widget.LinearLayoutManager;
import androidx.recyclerview.widget.RecyclerView;

import com.nuranova.phonekey.PhoneKeyApplication;
import com.nuranova.phonekey.R;
import com.nuranova.phonekey.databinding.FragmentActivityBinding;
import com.nuranova.phonekey.databinding.ItemActivityLogBinding;
import com.nuranova.phonekey.model.ActivityLogItem;
import com.nuranova.phonekey.network.PhoneKeyConnectionManager;
import com.nuranova.phonekey.protocol.IsoTimestampParser;

import java.util.ArrayList;
import java.util.List;

/**
 * Displays bounded non-sensitive Android PhoneKey activity history with user-approved clearing.
 */
public final class ActivityFragment extends Fragment {

    private FragmentActivityBinding binding;
    private ActivityAdapter adapter;

    @Nullable
    @Override
    public View onCreateView(
            @NonNull LayoutInflater inflater,
            @Nullable ViewGroup container,
            @Nullable Bundle savedInstanceState
    ) {
        binding = FragmentActivityBinding.inflate(inflater, container, false);
        return binding.getRoot();
    }

    @Override
    public void onViewCreated(@NonNull View view, @Nullable Bundle savedInstanceState) {
        super.onViewCreated(view, savedInstanceState);

        PhoneKeyConnectionManager mgr = ((PhoneKeyApplication) requireActivity().getApplication()).getConnectionManager();
        adapter = new ActivityAdapter();
        binding.rvActivity.setLayoutManager(new LinearLayoutManager(requireContext()));
        binding.rvActivity.setAdapter(adapter);

        binding.btnClearHistory.setOnClickListener(v ->
                new AlertDialog.Builder(requireContext())
                        .setTitle("Clear Activity History")
                        .setMessage("Clear all locally stored non-sensitive PhoneKey activity records?")
                        .setPositiveButton("Clear", (d, w) -> mgr.clearActivityHistory())
                        .setNegativeButton("Cancel", null)
                        .show()
        );

        mgr.getActivityHistory().observe(getViewLifecycleOwner(), list -> {
            if (binding == null) return;
            adapter.submitList(list);
            binding.tvEmptyActivity.setVisibility(list.isEmpty() ? View.VISIBLE : View.GONE);
        });
    }

    private final class ActivityAdapter extends RecyclerView.Adapter<ActivityAdapter.Holder> {

        private final List<ActivityLogItem> items = new ArrayList<>();

        void submitList(@NonNull List<ActivityLogItem> next) {
            items.clear();
            items.addAll(next);
            notifyDataSetChanged();
        }

        @NonNull
        @Override
        public Holder onCreateViewHolder(@NonNull ViewGroup parent, int viewType) {
            ItemActivityLogBinding b = ItemActivityLogBinding.inflate(
                    LayoutInflater.from(parent.getContext()), parent, false
            );
            return new Holder(b);
        }

        @Override
        public void onBindViewHolder(@NonNull Holder holder, int position) {
            ActivityLogItem item = items.get(position);
            holder.b.tvLogTitle.setText(item.getTitle());
            holder.b.tvLogCategory.setText(item.getCategory().name());
            holder.b.tvLogDescription.setText(item.getDescription());

            String time = IsoTimestampParser.formatLocalShort(item.getTimestampUtcMillis());
            String pc = item.getComputerName() != null ? " • " + item.getComputerName() : "";
            holder.b.tvLogTimestamp.setText(time + pc);

            int colorRes;
            switch (item.getOutcome()) {
                case SUCCESS: colorRes = R.color.state_success; break;
                case WARNING: colorRes = R.color.state_warning; break;
                case FAILURE: colorRes = R.color.state_error; break;
                default: colorRes = R.color.electric_blue; break;
            }
            holder.b.tvLogCategory.setTextColor(ContextCompat.getColor(requireContext(), colorRes));
        }

        @Override
        public int getItemCount() {
            return items.size();
        }

        final class Holder extends RecyclerView.ViewHolder {
            final ItemActivityLogBinding b;
            Holder(ItemActivityLogBinding b) {
                super(b.getRoot());
                this.b = b;
            }
        }
    }

    @Override
    public void onDestroyView() {
        super.onDestroyView();
        binding = null;
    }
}
